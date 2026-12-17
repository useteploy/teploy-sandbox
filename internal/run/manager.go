package run

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/egress"
)

const (
	DefaultTTL      = 30 * time.Minute
	DefaultMemoryMB = 1024
	DefaultCPUs     = 1.0
	DefaultPids     = 256
	MaxTTL          = 24 * time.Hour
	// DefaultSandboxUser is the non-root account runs use unless the
	// request opts into root. The Ship sandbox images define it (uid 1000,
	// passwordless sudo); an image without it falls back to root.
	DefaultSandboxUser = "ship"
)

// ParseUser resolves the wire value of CreateRequest.User: "" or "default"
// is the daemon's sandbox user, "root" opts into root. Anything else is
// refused — the request chooses between the two, it does not name accounts.
func ParseUser(raw string) (root bool, err error) {
	switch raw {
	case "", "default":
		return false, nil
	case RootUser:
		return true, nil
	default:
		return false, fmt.Errorf("%w: user must be \"default\" or \"root\", got %q", ErrBadRequest, raw)
	}
}

var (
	ErrNotFound   = errors.New("run not found")
	ErrBadRequest = errors.New("bad request")
	// ErrStopped: the call needs a container and the run is stopped (see
	// lifecycle.go). ErrRunning: the call needs a stopped run. Both are
	// conflicts with the run's state, not missing runs.
	ErrStopped = errors.New("run is stopped")
	ErrRunning = errors.New("run is running")
	// ErrAtCapacity: the daemon is running as many runs as it was told it
	// may. Nothing is wrong with the request; another daemon, or a later
	// attempt, can take it.
	ErrAtCapacity = errors.New("at capacity")
	// ErrTooManyRequests: a per-run rate limit was exceeded (e.g. explicit
	// memory checkpoints requested faster than --vm-memory-checkpoint-min).
	ErrTooManyRequests = errors.New("too many requests")
)

// Network tiers. The wire accepts "egress" as an alias for
// NetworkAllowlist — it is what every deployed caller sends today and
// the name is only misleading now that "open" is also egress.
const (
	// NetworkNone: no interfaces but loopback. The default, and the
	// only tier where a compromised run provably cannot phone home.
	NetworkNone = "none"
	// NetworkAllowlist: the internal bridge plus the daemon's allowlist
	// proxy. Default-deny — see internal/egress.
	NetworkAllowlist = "allowlist"
	// NetworkOpen: an ordinary NAT'd bridge, no proxy, no filtering.
	// This is not a wider allowlist, it is the absence of one: raw TCP
	// on any port to anywhere the host can route, the box's LAN
	// included. Reserved for runs whose code is already trusted.
	NetworkOpen = "open"
)

// ParseNetwork resolves the wire value to a tier.
func ParseNetwork(raw string) (string, error) {
	switch raw {
	case "", NetworkNone:
		return NetworkNone, nil
	case NetworkAllowlist, "egress":
		return NetworkAllowlist, nil
	case NetworkOpen:
		return NetworkOpen, nil
	default:
		return "", fmt.Errorf("%w: network must be \"none\", \"allowlist\" (alias \"egress\") or \"open\", got %q", ErrBadRequest, raw)
	}
}

// EgressProxy hands a run the proxy URL to inject, and reclaims it when
// the run dies. Runs with no per-run entries share the deployment's
// proxy; a run that passed egressAllow gets its own (see egress.Pool).
type EgressProxy interface {
	OpenFor(runID string, extra []string) (string, error)
	Close(runID string)
}

// Run is one live sandboxed environment.
type Run struct {
	ID      string `json:"id"`
	Image   string `json:"image"`
	Network string `json:"network"`
	// User is the account the run's processes actually run as: the sandbox
	// user, or "root" (requested, or the fallback for an image without the
	// sandbox user).
	User        string `json:"user"`
	ContainerID string `json:"-"`
	// Warm describes the run's warm-cache volume when it has one.
	Warm *WarmState `json:"warm,omitempty"`
	// CacheDir/CachePath are the warm volume's host directory and its
	// in-container mount point. CachePath rides along because Snapshot
	// needs the mount point to bake volume bytes into the image.
	CacheDir  string    `json:"-"`
	CachePath string    `json:"-"`
	CreatedAt time.Time `json:"createdAt"`
	// ExpiresAt is the running deadline. A stopped run keeps the deadline
	// it had and is not reaped by it; RetainUntil governs it instead.
	ExpiresAt time.Time `json:"expiresAt"`
	// State is StateRunning or StateStopped. A stopped run has no
	// container: its filesystem is held in a snapshot until resume.
	State string `json:"state"`
	// Labels are the caller's own key/value metadata, opaque to the daemon.
	Labels map[string]string `json:"labels,omitempty"`
	// OnExpire is what the reaper does at ExpiresAt: OnExpireDestroy or
	// OnExpireStop.
	OnExpire string `json:"onExpire"`
	// Usage is filled in on the copies Get/List hand out.
	Usage RunUsage `json:"usage"`
	// StoppedAt and RetainUntil are set only while stopped; a stopped run
	// is deleted, snapshot included, once RetainUntil passes.
	StoppedAt   *time.Time `json:"stoppedAt,omitempty"`
	RetainUntil *time.Time `json:"retainUntil,omitempty"`
	// ForkedFrom is the run this one was forked from, when it was.
	ForkedFrom string `json:"forkedFrom,omitempty"`
	// Remote is the off-host side of a stopped run, when the daemon has
	// remote storage (see remote.go): whether the stop is durable there
	// and whether this host still has a copy. Guarded by Manager.mu and
	// copy-on-write, like Lease.
	Remote *RemoteState `json:"remote,omitempty"`
	// Lease is the run's writable-takeover lease when one is held (see
	// lease.go). Guarded by Manager.mu and copy-on-write: the pointer is
	// replaced, never mutated, so the copies Get/List hand out stay
	// consistent snapshots.
	Lease *LeaseState `json:"lease,omitempty"`
	// Access is the run's access state (access.go), on the copies Get and
	// List hand out, and only when the daemon has access on.
	Access *AccessView `json:"access,omitempty"`
	// Memory is what a stopped run says of its memory image, and
	// ResumedFrom how a run came back from its last stop (memory.go): on
	// the copies Get and List hand out, and only when the driver keeps
	// memory images.
	Memory      *MemoryView `json:"memory,omitempty"`
	ResumedFrom string      `json:"resumedFrom,omitempty"`
	// Fork is how a fork's child was made (fork_memory.go): on the
	// copies Get and List hand out, only when the driver keeps memory
	// images, and only for a child this daemon life made.
	Fork *ForkView `json:"fork,omitempty"`

	// leaseGen is the run's monotonic lease generation counter — it only
	// grows, so credentials from any earlier lease stay dead forever.
	// execs counts in-flight execs/writes, which fence lease takeovers;
	// recoverableExecs counts the subset admitted as recoverable execs so
	// a forced fork admits only those and never a plain exec or write.
	// Both guarded by Manager.mu.
	leaseGen         uint64
	execs            int
	recoverableExecs int
	exclusive        bool
	removing         bool
	pendingCleanup   bool

	// What it takes to recreate the container on resume or fork. Guarded
	// by Manager.mu and never mutated in place (the maps and slices are
	// shared with the copies Get/List hand out).
	env         map[string]string
	egressAllow []string
	limits      Limits
	warmReq     *WarmRequest
	// snapshot is the stop snapshot while stopped. images are snapshot
	// refs this run's container was created from, which Docker will not
	// delete while that container exists: they go when it does.
	snapshot string
	images   []string
	// base is the snapshot of the run's last upload to remote storage,
	// kept on this host for as long as the next upload can be sent
	// against it. remoteGen is the generation of the run's remote record
	// this daemon last wrote or read (0: it has none), remoteHeld whether
	// that record says this daemon runs the run, and remoteKey the run's
	// wrapped data key. All guarded by Manager.mu.
	base       string
	remoteGen  uint64
	remoteHeld bool
	remoteKey  string
	// Key custody metadata (empty/false/nil when --remote-kms is unset).
	// Raw key bytes are NEVER stored on Run or in runs.json.
	tenant           string
	remoteKID        string
	remoteLegacy     bool
	remoteWasDurable bool
	remotePinKID     string
	remotePinSHA256  string
	remoteBases      map[string]string
	// leftover is a container a failed resume could not remove. It still
	// holds the run's container name, so it must go before the next try.
	leftover string
	// runningFor is the time spent running before the current stretch;
	// runningSince is when the current stretch began (zero while stopped).
	runningFor   time.Duration
	runningSince time.Time
	// usageCarry is the run's usage outside its current container,
	// usageLive the latest delta of usageLiveFor, usageBase the VM's
	// cumulative counters already folded into usageCarry when a paused VM
	// was resumed in place, and pausedUsage the counters folded at a
	// paused stop (usage.go). Guarded by Manager.mu.
	usageCarry   usageTotals
	usageLive    UsageSample
	usageBase    UsageSample
	pausedUsage  UsageSample
	usageLiveFor string
	// usageGen counts the run's containers (bumped at every stop): a
	// sample started under one is dropped if it lands under the next,
	// which a VM's reused name would not tell apart.
	usageGen uint64
	// instance identifies this Run object among all the manager
	// registered. Another built for the same run is another VM, whatever
	// its container is named and whatever its generation: a Run built
	// from a record starts again at generation zero. Set when the Run is
	// registered (registerRunLocked), never after.
	instance uint64
	// The run's access state (access.go): its epoch, its ports (copy on
	// write), whether it moved here from remote storage since it last
	// ran (its next resume raises the epoch), whether its access streams
	// are being closed for a stop, and what its streams moved. Guarded
	// by Manager.mu.
	accessEpoch   int64
	accessPorts   []PortSpec
	accessMoved   bool
	accessClosing bool
	accessBytes   accessBytes
	// accessDirty: the ports were changed here since the last record
	// this daemon wrote or took. A newer record then does not simply
	// replace them: the two are merged failing closed (mergePorts).
	accessDirty bool
	// firstRecordTried: a write of the run's first record has been
	// attempted (noted on disk before it), so with no generation known
	// that record may be in remote storage all the same (its answer
	// lost, or the daemon died before noting it). Guarded by Manager.mu.
	firstRecordTried bool

	// memory is the run's memory image while it is stopped (memory.go):
	// nil when none is kept, and memoryNote says why none is. resumedFrom
	// is how the run came back from its last stop. paused is true while a
	// stopped VM is kept paused in its --vm-stop-grace window (never
	// persisted); pausedEvicted records an eviction that raced with stopIf.
	// All guarded by Manager.mu, and replaced, never mutated.
	memory     *MemoryImage
	memoryNote *memoryNote
	// remoteMemory describes the off-host memory image paired with this run's
	// current stop or explicit memory checkpoint (R1, no host-local key).
	remoteMemory *RemoteMemoryMeta
	// checkpointMemory is the most recent local memory image captured by an
	// explicit running-run memory checkpoint; released on next checkpoint,
	// stop, or destroy.
	checkpointMemory       *MemoryImage
	lastMemoryCheckpointAt time.Time
	// lastMemoryCheckpointFailed: the last explicit memory checkpoint
	// charged the rate limit and then failed, so the next is allowed
	// after a tenth of the window and not the whole of it.
	lastMemoryCheckpointFailed bool
	resumedFrom                string
	paused                     bool
	pausedEvicted              bool
	// forkView is how this run was made, when it is a fork's child made
	// by a driver that keeps memory images (fork_memory.go). Guarded by
	// Manager.mu, set before the run is registered and never mutated.
	forkView *ForkView

	// Periodic disk checkpoints (checkpoint.go). Guarded by Manager.mu.
	checkpointInterval    time.Duration
	nextCheckpointAt      time.Time
	checkpoints           []string
	lastCheckpoint        *CheckpointInfo
	lastCapturedAt        time.Time
	lastCapturedPauseMs   int64
	capturing             bool
	captureDone           chan struct{}
	checkpointAdvancing   bool
	checkpointAdvanceDone chan struct{}
}

// RunUsage is what a run has consumed so far.
type RunUsage struct {
	// RunningSec is the total time spent in StateRunning, accumulated
	// across stop/resume and including the current stretch.
	RunningSec int64 `json:"runningSec"`
	// The sampled observations (usage.go): only with sampling on
	// (--usage-interval), and each only once the driver has read it.
	// CPUSeconds, RxBytes and TxBytes only grow for the run's life on
	// this daemon; DiskBytes is the latest level; SampledAt is when the
	// last sample was taken.
	CPUSeconds *float64   `json:"cpuSeconds,omitempty"`
	RxBytes    *int64     `json:"rxBytes,omitempty"`
	TxBytes    *int64     `json:"txBytes,omitempty"`
	DiskBytes  *int64     `json:"diskBytes,omitempty"`
	SampledAt  *time.Time `json:"sampledAt,omitempty"`
	// What the run's access streams moved (access.go), only with access
	// on: Rx is what the guest received through them, Tx what it sent,
	// and the Anon pair the part of each through public ports.
	AccessRxBytes     *int64 `json:"accessRxBytes,omitempty"`
	AccessTxBytes     *int64 `json:"accessTxBytes,omitempty"`
	AccessAnonRxBytes *int64 `json:"accessAnonRxBytes,omitempty"`
	AccessAnonTxBytes *int64 `json:"accessAnonTxBytes,omitempty"`
}

// WarmState is the warm-cache view of a run: which repo's volume it
// holds, whether it booted from the warm template (false = the
// repo-setup flow must clone cold), and the template's lockfile hash.
type WarmState struct {
	Repo     string `json:"repo"`
	Booted   bool   `json:"booted"`
	LockHash string `json:"lockHash,omitempty"`
	RepoDir  string `json:"repoDir,omitempty"`
}

// CreateRequest is the POST /v1/runs body.
type CreateRequest struct {
	Image   string            `json:"image"`
	Env     map[string]string `json:"env,omitempty"`
	TTLSec  int               `json:"ttlSec,omitempty"`
	Network string            `json:"network,omitempty"`
	// EgressAllow is EXTRA allowlist entries for this run only,
	// appended to the daemon's list. Same grammar as SBX_EGRESS_ALLOW
	// (host, .suffix, host:port). Meaningless on "none"/"open" and
	// refused there rather than silently ignored.
	EgressAllow []string `json:"egressAllow,omitempty"`
	Limits      *Limits  `json:"limits,omitempty"`
	// Warm gives the run a private volume for the repo, seeded from the
	// warm template when one exists (see WarmRequest); rejected when
	// the daemon has no cache store configured.
	Warm *WarmRequest `json:"warm,omitempty"`
	// User is "default" (or absent) for the daemon's non-root sandbox user,
	// "root" to run as root — for a project whose suite needs it (chown in
	// tests, binding low ports). Root stays reachable from the default
	// through passwordless sudo.
	User string `json:"user,omitempty"`
	// Labels are caller metadata returned on the run (ValidateLabels).
	Labels map[string]string `json:"labels,omitempty"`
	// OnExpire is "destroy" (or absent) to remove the run at its deadline,
	// "stop" to stop it there instead (see Manager.Stop).
	OnExpire string `json:"onExpire,omitempty"`
	// CheckpointSec optionally overrides the daemon's --checkpoint-interval
	// for this run (minimum 60, at most --checkpoint-interval; 0 inherits).
	CheckpointSec int `json:"checkpointSec,omitempty"`
	// ID optionally supplies the run's ULID (required in pushed key-custody
	// mode so Cloud's wrapped hold key binds to the run ID).
	ID string `json:"id,omitempty"`
	// Key custody fields (additive; refused when --remote-kms is unset).
	Tenant string            `json:"tenant,omitempty"`
	Keys   *KeyBundle        `json:"keys,omitempty"`
	Bases  map[string]string `json:"bases,omitempty"`
	Expect *RemoteExpect     `json:"expect,omitempty"`
}

func (r CreateRequest) String() string {
	return fmt.Sprintf("CreateRequest{id:%q image:%q tenant:%q keys:%v}", r.ID, r.Image, r.Tenant, r.Keys)
}
func (r CreateRequest) GoString() string { return r.String() }
func (r CreateRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", r.ID),
		slog.String("image", r.Image),
		slog.String("tenant", r.Tenant),
		slog.Any("keys", r.Keys),
	)
}

type Limits struct {
	MemoryMB int     `json:"memoryMb,omitempty"`
	CPUs     float64 `json:"cpus,omitempty"`
	Pids     int     `json:"pids,omitempty"`
}

// Manager owns the run registry, lifecycle, and the TTL reaper — every
// run's container dies at its deadline no matter what (the preview-env
// lesson); a run that asked for onExpire "stop" leaves a snapshot behind.
type Manager struct {
	runtime Runtime
	log     *slog.Logger
	now     func() time.Time

	// ProxyURL is stamped into every allowlist run's CreateSpec (the
	// deployment-wide proxy on the internal egress bridge's gateway).
	ProxyURL string
	// Egress serves per-run allowlists; nil means egressAllow is
	// refused (the daemon has no proxy to extend).
	Egress EgressProxy
	// Cache is the warm per-repo volume store; nil means the `warm`
	// create option is refused.
	Cache *CacheStore
	// SandboxUser is the non-root account a default run uses
	// (DefaultSandboxUser unless the operator changed it). Empty runs every
	// run as root, the behaviour before the account existed.
	SandboxUser string
	// StoppedRetention is how long a stopped run is kept before the reaper
	// deletes it and its snapshot.
	StoppedRetention time.Duration
	// OffHost is remote storage for stopped runs; nil keeps every
	// snapshot on this host only, as before it existed (see remote.go).
	OffHost OffHost
	// LocalCache is LocalKeep (or "") or LocalDrop: what happens to the
	// local copy of a snapshot once it is durable in remote storage.
	LocalCache string
	// PublishTimeout bounds one upload or restore.
	PublishTimeout time.Duration
	// RemoteSyncInterval and RemoteGCInterval pace remote upkeep.
	RemoteSyncInterval time.Duration
	RemoteGCInterval   time.Duration
	// SnapshotRetry is how long a caller snapshot whose upload failed is
	// retried before it stays on this host only; zero is no retry, the
	// permanent semantics a failed upload has always had.
	SnapshotRetry time.Duration
	// RemoteScrubInterval paces the check that what this daemon reports
	// durable still is (ScrubRemote); negative turns it off.
	RemoteScrubInterval time.Duration
	// RemoteScrubReadBytes is how much of the chunks of what this daemon
	// reports durable each scrub reads and holds to their SHA-256 (the
	// scrub that reads, ScrubRemote); zero reads nothing.
	RemoteScrubReadBytes int64
	// RecoverableMaxTimeout is the longest timeout a recoverable exec may
	// ask for (DefaultRecoverableMaxTimeout unless serve says otherwise).
	RecoverableMaxTimeout time.Duration
	// UsageInterval paces the per-run usage sampler (usage.go); zero
	// samples nothing.
	UsageInterval time.Duration
	usageRounds   atomic.Uint64
	// CheckpointInterval is the daemon's default (and maximum) periodic disk
	// checkpoint cadence (--checkpoint-interval); zero disables periodic
	// checkpoints.
	CheckpointInterval time.Duration
	// Transfers is how many uploads and restores run at once
	// (DefaultTransfers when zero); with more than one, uploads take at
	// most all but one of them. Set before the first one.
	Transfers int
	// MemoryImages is the driver's keeping of stopped runs' memory
	// images (memory.go), for a driver that keeps them; nil otherwise,
	// and then a stop and a resume are what they were before images
	// existed. Set before the registry is loaded.
	MemoryImages MemoryKeeper
	// MemorySettle bounds how long a stop that dropped a memory image
	// for room waits for the pool to show it when the pool's reading
	// has not moved (memory.go); zero is DefaultMemorySettle.
	MemorySettle time.Duration
	// MemoryCheckpointMin is the minimum interval between explicit memory
	// checkpoints (POST /v1/runs/{id}/checkpoint {memory: true}) per run
	// (--vm-memory-checkpoint-min); zero uses DefaultMemoryCheckpointMin (10m).
	MemoryCheckpointMin time.Duration
	pausedHookOnce      sync.Once

	mu   sync.Mutex
	runs map[string]*Run
	// instances is how many Run objects were registered: each took the
	// next number as its instance (Run.instance). checkpointUploads counts,
	// by run,
	// the checkpoint uploads in flight: here and not on the Run, since a
	// Run built from a record while an older VM's upload still runs knows
	// nothing of that upload. Guarded by mu.
	instances         uint64
	checkpointUploads map[string]int

	// snapshotNotes are caller snapshots' standing with remote storage:
	// an upload owed and being retried, in flight, or a delete owed
	// (remote_snapshots.go). Keyed by the local ref.
	snapshotNotes map[string]*snapshotNote

	// statePath is the durable registry file ("" = memory only). persistMu
	// orders writers so an older registry can never replace a newer one;
	// it is taken before mu, never under it.
	statePath  string
	persistMu  sync.Mutex
	stateDirty atomic.Bool

	// tombstones are runs destroyed here whose remote record does not
	// say so yet, with the generation that will. remoteSeen is the
	// generation at which each remote run this daemon has no record of
	// was last looked at. orphans are the snapshots held by runs the
	// previous daemon life lost, kept until the first sync has decided
	// which of those runs come back. All guarded by mu.
	tombstones       map[string]uint64
	tombstoneTenants map[string]string
	// accessFloors are epochs of runs this daemon let go of while its
	// epoch was ahead of the run's record (a revoke here whose write
	// failed): adopting the run again never goes below them. Persisted.
	accessFloors map[string]int64
	remoteSeen   map[string]uint64
	orphans      []string
	// remoteStopped are the runs remote storage has, stopped, that this
	// daemon has no record of (key custody, pushed mode, where such a run
	// is not adopted): counted in Capacity's StoppedRemote from their
	// records' public sections. Guarded by mu; not persisted.
	remoteStopped map[string]bool
	lastSync      time.Time
	lastGC        time.Time
	lastScrub     time.Time
	maintaining   atomic.Bool
	publishing    atomic.Bool

	// forking are the IDs of fork children whose record is in remote
	// storage and whose VM is still booting: runs the registry does not
	// list yet, and that a sync must not take for runs a crash lost.
	// fetching are snapshots a create is restoring from remote storage
	// before any run holds them; written to the registry file, so that a
	// crash in between does not leave one nothing will ever name. pins
	// are snapshots an upload that holds no run still reads, and
	// releaseOwed those of them whose last holder let go meanwhile. All
	// guarded by mu.
	forking     map[string]struct{}
	reserving   map[string]struct{}
	fetching    map[string]int
	pins        map[string]int
	releaseOwed map[string]bool

	// backoff paces uploads the upkeep retries after the same
	// verification failure over and over (publishBackoff). Guarded by mu;
	// not persisted.
	backoff map[string]*uploadBackoff
	// scrubJitter is how long before a daemon's start its last scrub
	// counts as having been (random within the interval; tests set it).
	scrubJitter func(time.Duration) time.Duration

	// transfers bounds uploads and restores together; uploads bounds the
	// uploads among them to one fewer, so that a restore always has a
	// transfer no upload can hold (transferSlot).
	transferOnce sync.Once
	transfers    chan struct{}
	uploads      chan struct{}

	// execLog holds the recoverable execs (execlog.go): memory only.
	execLog *execRegistry

	// access is nil unless access is on (access.go).
	access *accessState
}

func NewManager(runtime Runtime, log *slog.Logger) *Manager {
	m := &Manager{
		runtime:           runtime,
		log:               log,
		now:               time.Now,
		runs:              make(map[string]*Run),
		checkpointUploads: make(map[string]int),

		tombstones:       make(map[string]uint64),
		tombstoneTenants: make(map[string]string),
		accessFloors:     make(map[string]int64),
		snapshotNotes:    make(map[string]*snapshotNote),
		remoteSeen:       make(map[string]uint64),
		forking:          make(map[string]struct{}),
		reserving:        make(map[string]struct{}),
		fetching:         make(map[string]int),
		pins:             make(map[string]int),
		releaseOwed:      make(map[string]bool),

		SandboxUser:      DefaultSandboxUser,
		StoppedRetention: DefaultStoppedRetention,
		SnapshotRetry:    DefaultSnapshotRetry,

		RecoverableMaxTimeout: DefaultRecoverableMaxTimeout,
	}
	m.execLog = newExecRegistry(func() time.Time { return m.now() })
	return m
}

// registerRunLocked puts run in the registry under its ID as the next
// instance of its run. Every Run that enters the registry does so through
// here, and nothing else sets instance. Caller holds mu.
func (m *Manager) registerRunLocked(run *Run) {
	m.instances++
	run.instance = m.instances
	m.runs[run.ID] = run
}

// beginUploadLocked, endUploadLocked and uploadingLocked keep, by run, how
// many checkpoint uploads are in flight. A second checkpoint and a key
// push wait on that, whichever Run of the run is current: an upload
// begun for a VM that has since stopped is still writing. Caller holds mu.
func (m *Manager) beginUploadLocked(id string) {
	if m.checkpointUploads == nil {
		m.checkpointUploads = make(map[string]int)
	}
	m.checkpointUploads[id]++
}

func (m *Manager) endUploadLocked(id string) {
	if m.checkpointUploads[id] <= 1 {
		delete(m.checkpointUploads, id)
		return
	}
	m.checkpointUploads[id]--
}

func (m *Manager) uploadingLocked(id string) bool {
	return m.checkpointUploads[id] > 0
}

// SetClock overrides time for tests.
func (m *Manager) SetClock(now func() time.Time) { m.now = now }

func (m *Manager) Create(ctx context.Context, req CreateRequest) (*Run, error) {
	defer req.Keys.Wipe()
	if strings.TrimSpace(req.Image) == "" {
		return nil, fmt.Errorf("%w: image is required", ErrBadRequest)
	}
	custody := m.custody()
	if custody == nil {
		if req.ID != "" || req.Tenant != "" || req.Keys != nil || req.Bases != nil || req.Expect != nil {
			return nil, fmt.Errorf("%w: key custody is not enabled on this daemon (--remote-kms)", ErrBadRequest)
		}
	}
	if err := validateBases(req.Bases); err != nil {
		return nil, err
	}
	if err := validateExpect(req.Expect, false, false); err != nil {
		return nil, err
	}
	// "snapshot:<id>" names a snapshot in remote storage by the name it
	// has on every host; from here on it is this host's reference. Only
	// with remote storage: without it the string is the driver's.
	image, portable, err := m.resolveImage(req.Image)
	if err != nil {
		return nil, err
	}
	req.Image = image
	// A driver that cannot honour every create says so first, in its own
	// words, rather than through whichever later check happens to trip.
	if admitter, ok := m.runtime.(CreateAdmitter); ok {
		if err := admitter.AdmitCreate(req); err != nil {
			return nil, err
		}
	}
	network, err := ParseNetwork(req.Network)
	if err != nil {
		return nil, err
	}
	// Validate before anything is created: a typo'd entry must fail the
	// request, not produce a run that quietly cannot reach the host the
	// caller asked for.
	extra, err := egress.ValidateAllowlist(req.EgressAllow)
	if err != nil {
		return nil, fmt.Errorf("%w: egressAllow %s", ErrBadRequest, err)
	}
	if len(extra) > 0 && m.Egress == nil {
		return nil, fmt.Errorf("%w: this daemon has no egress proxy, so egressAllow cannot be honoured", ErrBadRequest)
	}
	if len(extra) > 0 && network != NetworkAllowlist {
		return nil, fmt.Errorf("%w: egressAllow needs network \"allowlist\" — %q has no allowlist to extend", ErrBadRequest, network)
	}
	wantRoot, err := ParseUser(req.User)
	if err != nil {
		return nil, err
	}
	ttl, err := resolveTTL(req.TTLSec)
	if err != nil {
		return nil, err
	}
	onExpire, err := ParseOnExpire(req.OnExpire)
	if err != nil {
		return nil, err
	}
	if err := ValidateLabels(req.Labels); err != nil {
		return nil, err
	}
	if network == NetworkAllowlist && m.ProxyURL == "" && m.Egress == nil {
		return nil, fmt.Errorf("%w: allowlist network unavailable: proxy/firewall required", ErrBadRequest)
	}

	now := m.now()
	runID := NewULID(now)
	releaseID := func() {}
	if req.ID != "" {
		releaseID, err = m.reserveIDs(req.ID)
		if err != nil {
			return nil, err
		}
		defer releaseID()
		runID = req.ID
	}
	tenant := ""
	var holdKey PushedKey
	hasHoldKey := false
	if custody != nil {
		tenant = req.Tenant
		if tenant == "" {
			tenant = DefaultTenant
		}
		if !ValidTenant(tenant) {
			return nil, fmt.Errorf("%w: tenant %q must match [a-z0-9-]{1,64}", ErrBadRequest, tenant)
		}
		if m.OffHost.Pushed() {
			if req.ID == "" {
				return nil, fmt.Errorf("%w: id is required in pushed key-custody mode", ErrBadRequest)
			}
			if req.Keys == nil || req.Keys.Hold == nil {
				return nil, fmt.Errorf("%w: keys.hold is required in pushed key-custody mode", ErrBadRequest)
			}
			holdKey = *req.Keys.Hold
			defer func() { holdKey.Raw = "" }()
			hasHoldKey = true
			if _, _, err := validatePushedKeyShape(holdKey, tenant, runID); err != nil {
				return nil, err
			}
		} else if req.Keys != nil && req.Keys.HasRaw() {
			return nil, fmt.Errorf("%w: pushed keys are only accepted in pushed mode (--remote-kms pushed)", ErrBadRequest)
		}
	}

	boot := bootRequest{
		id:      runID,
		image:   req.Image,
		env:     maps.Clone(req.Env),
		network: network,
		extra:   extra,
		limits:  resolveLimits(req.Limits),
		user:    RootUser,
	}
	if !wantRoot && m.SandboxUser != "" {
		boot.user = m.SandboxUser
	}
	if req.Warm != nil {
		if m.Cache == nil {
			return nil, fmt.Errorf("%w: this daemon has no cache store (serve --cache-root)", ErrBadRequest)
		}
		slug, err := NormalizeSlug(req.Warm.Repo)
		if err != nil {
			return nil, err
		}
		path, err := ValidateWarmPath(req.Warm.Path)
		if err != nil {
			return nil, err
		}
		boot.warm = &WarmRequest{Repo: slug, Path: path}
	}

	checkpointInterval, err := m.resolveCheckpointInterval(req.CheckpointSec, 0)
	if err != nil {
		return nil, err
	}
	run := &Run{
		Image:              req.Image,
		CreatedAt:          now,
		ExpiresAt:          now.Add(ttl),
		Labels:             maps.Clone(req.Labels),
		OnExpire:           onExpire,
		tenant:             tenant,
		remoteBases:        cloneBases(req.Bases),
		checkpointInterval: checkpointInterval,
	}
	if checkpointInterval > 0 {
		run.nextCheckpointAt = now.Add(checkpointInterval)
	}
	// Supply ephemeral open keys (if any) for snapshot:<id> restore, dropped
	// before Create returns.
	if custody != nil && m.OffHost.Pushed() && req.Keys != nil && len(req.Keys.Open) > 0 {
		releaseOpen, err := custody.SupplyOpenKeys(tenant, runID, req.Keys.Open)
		if err != nil {
			return nil, err
		}
		defer releaseOpen()
	}
	// absent: a snapshot reference of this daemon's for a snapshot this
	// host does not have. That is a snapshot named by its ID as much as
	// "snapshot:<id>" is — a reference is the ID between a fixed prefix
	// and suffix — and it is about to be fetched from remote storage.
	isSnapshot := portable || (m.OffHost != nil && m.ownsSnapshotRef(req.Image))
	absent := false
	if m.OffHost != nil && m.ownsSnapshotRef(req.Image) {
		if has, err := m.OffHost.HasLocal(ctx, req.Image); err == nil && !has {
			absent = true
		}
	}
	ensureOpts := EnsureOptions{Tenant: tenant, Bases: req.Bases}
	if req.Expect != nil {
		ensureOpts.ExpectKID = req.Expect.KID
	}
	if portable || absent {
		// Named by its ID: a caller's snapshot, never a run's stop.
		if custody != nil && m.OffHost.Pushed() && req.Expect == nil {
			return nil, fmt.Errorf("%w: expect is required when creating from a snapshot in pushed mode", ErrBadRequest)
		}
		if err := m.admitPortable(ctx, req.Image); err != nil {
			return nil, err
		}
	}
	if custody != nil && isSnapshot {
		if m.OffHost.Pushed() && req.Expect == nil {
			return nil, fmt.Errorf("%w: expect is required when creating from a snapshot in pushed mode", ErrBadRequest)
		}
		if snapID, ok := m.OffHost.RemoteID(req.Image); ok && req.Expect != nil && req.Expect.Snapshot != "" && req.Expect.Snapshot != snapID {
			return nil, fmt.Errorf("%w: expect.snapshot %q does not match requested snapshot %q", ErrRemoteConflict, req.Expect.Snapshot, snapID)
		}
		meta, found, metaErr := custody.SnapshotMeta(ctx, req.Image, "")
		if metaErr != nil && req.Expect != nil && req.Expect.KID == LegacyKID {
			// For a legacy v1 snapshot, retry with the snapshot's owner run if known.
			if _, owner, ok, pErr := m.OffHost.SnapshotPurpose(ctx, req.Image); pErr == nil && ok && owner != "" {
				ensureOpts.LegacyRun = owner
				meta, found, metaErr = custody.SnapshotMeta(ctx, req.Image, owner)
			}
		}
		if metaErr != nil {
			// Fail closed on remote metadata errors; never skip tenant/expect checks.
			return nil, metaErr
		}
		if found {
			if meta.V2 && meta.Tenant != "" && meta.Tenant != tenant {
				return nil, fmt.Errorf("%w: snapshot belongs to tenant %s, not %s", ErrBadRequest, meta.Tenant, tenant)
			}
			if req.Expect != nil && req.Expect.KID == LegacyKID && meta.Run != "" {
				ensureOpts.LegacyRun = meta.Run
			}
		} else {
			// Local-only snapshot (not yet in remote storage): enforce tenant and
			// key checks from this daemon's snapshot notes or owning run.
			localTenant, localKID := m.localSnapshotCustody(req.Image)
			if localTenant == "" && m.OffHost.Pushed() {
				return nil, fmt.Errorf("%w: snapshot %q is not in remote storage and has no known local tenant owner", ErrBadRequest, req.Image)
			}
			if localTenant != "" && localTenant != tenant {
				return nil, fmt.Errorf("%w: snapshot belongs to tenant %s, not %s", ErrBadRequest, localTenant, tenant)
			}
			if req.Expect != nil && localKID != "" && req.Expect.KID != localKID {
				return nil, fmt.Errorf("%w: local snapshot is under key %s, expected %s", ErrRemoteConflict, localKID, req.Expect.KID)
			}
		}
	}
	// A snapshot that is in remote storage and not on this host is
	// fetched first. One that is in neither is "not found". What the
	// fetch materialized is the run's to release: the registry would
	// otherwise never name it, and nothing collects what the registry
	// does not name. Until the run exists the registry file names it as
	// being fetched, so a crash between the fetch and the boot leaves
	// something the next start removes.
	// Only what is not here yet: a snapshot this host already has may be
	// a caller's own, which no restart may take for a fetch.
	fetching := absent
	if fetching {
		m.mu.Lock()
		m.fetching[req.Image]++
		m.mu.Unlock()
		m.persist()
	}
	settle := func() {
		if !fetching {
			return
		}
		m.mu.Lock()
		if m.fetching[req.Image]--; m.fetching[req.Image] <= 0 {
			delete(m.fetching, req.Image)
		}
		m.mu.Unlock()
		m.persist()
	}
	fetched, _, err := m.ensureLocalFor(ctx, req.Image, ensureOpts)
	if err != nil {
		settle()
		return nil, err
	}
	if fetched {
		run.images = []string{req.Image}
	}
	if hasHoldKey {
		kid, wrapped, err := custody.PutHoldKey(tenant, runID, holdKey)
		if err != nil {
			settle()
			if fetched {
				m.releaseImages(run.images)
			}
			return nil, err
		}
		run.remoteKey = wrapped
		run.remoteKID = kid
	}
	created, err := m.launch(ctx, boot, run)
	// Registered with the image it holds, or the image released: either
	// way it is no longer only a fetch.
	settle()
	if err != nil {
		if hasHoldKey {
			// If launch left no tracked rollback run behind, erase the cached key.
			m.mu.Lock()
			_, tracked := m.runs[runID]
			m.mu.Unlock()
			if !tracked {
				m.eraseHoldKey(runID, run.remoteKID)
			}
		}
		return nil, err
	}
	m.log.Info("run created", "id", created.ID, "image", req.Image, "network", network, "user", created.User, "egressAllow", len(extra), "expiresAt", created.ExpiresAt)
	return created, nil
}

// resolveTTL applies the create rules to a wire ttlSec: absent (or not
// positive) is the default, and nothing outlives MaxTTL.
func resolveTTL(ttlSec int) (time.Duration, error) {
	ttl := DefaultTTL
	if ttlSec > 0 {
		ttl = time.Duration(ttlSec) * time.Second
	}
	if ttl > MaxTTL {
		return 0, fmt.Errorf("%w: ttlSec exceeds the %s maximum", ErrBadRequest, MaxTTL)
	}
	return ttl, nil
}

func resolveLimits(req *Limits) Limits {
	limits := Limits{MemoryMB: DefaultMemoryMB, CPUs: DefaultCPUs, Pids: DefaultPids}
	if req != nil {
		if req.MemoryMB > 0 {
			limits.MemoryMB = req.MemoryMB
		}
		if req.CPUs > 0 {
			limits.CPUs = req.CPUs
		}
		if req.Pids > 0 {
			limits.Pids = req.Pids
		}
	}
	return limits
}

// bootRequest is everything needed to start a run's container, already
// validated and normalized: the one description create, resume and fork
// all boot from.
type bootRequest struct {
	id string
	// image is what the container is created from — the requested image
	// on create, a snapshot on resume and fork.
	image   string
	env     map[string]string
	network string
	// extra is the run's own allowlist entries (validated).
	extra  []string
	limits Limits
	// user is the account to run as; an image without it falls back to root.
	user string
	// warm is the normalized warm request, nil for a run without a volume.
	warm *WarmRequest
	// memory is the stopped run's memory image, for a resume that has
	// one (nil otherwise).
	memory *MemoryImage
	// fork is the memory image of the fork whose child this is, and
	// forkParent the run it is a fork of, for a child of a fork of a
	// running run by a driver that forks from memory (nil otherwise).
	// forked says the boot is a fork's child's at all.
	fork       *ForkImage
	forkParent string
}

// bootResult is what a boot produced. It is filled in as far as the boot
// got even on failure, so a container that could not be rolled back can
// still be tracked with its volume.
type bootResult struct {
	containerID string
	user        string
	warm        *WarmState
	cacheDir    string
	cachePath   string
	// resumedFrom is how a run with a memory image came back
	// (ResumedFromMemory or ResumedFromDisk), and memoryNote why the
	// image was not used when it was not.
	resumedFrom string
	memoryNote  string
}

// ContainerName is the name a run's container (or VM) is created under.
func ContainerName(id string) string { return "teploy-sbx-" + strings.ToLower(id) }

// boot starts the container for b: warm volume, per-run proxy, container,
// snapshot seed. On failure it gives back everything it took — except when
// the container could not be removed: then leftover names it, its warm
// volume is still held, and the caller must keep track of both until a
// removal succeeds.
func (m *Manager) boot(ctx context.Context, b bootRequest) (res bootResult, leftover string, err error) {
	if len(b.extra) > 0 && m.Egress == nil {
		return res, "", fmt.Errorf("%w: this daemon has no egress proxy, so egressAllow cannot be honoured", ErrBadRequest)
	}
	spec := CreateSpec{
		Name:     ContainerName(b.id),
		Image:    b.image,
		Env:      b.env,
		MemoryMB: b.limits.MemoryMB,
		CPUs:     b.limits.CPUs,
		Pids:     b.limits.Pids,
		Network:  b.network,
		User:     b.user,
	}
	if b.network == NetworkAllowlist {
		if m.ProxyURL == "" && m.Egress == nil {
			return res, "", fmt.Errorf("%w: allowlist network unavailable: proxy/firewall required", ErrBadRequest)
		}
		// Only the allowlist tier has a proxy to point at. On "none"
		// there is nothing to reach and on "open" a proxy env var
		// would quietly re-impose the filter the caller opted out of.
		spec.ProxyURL = m.ProxyURL
	}

	seedFromSnapshot := false
	if b.warm != nil {
		if m.Cache == nil {
			return res, "", fmt.Errorf("%w: this daemon has no cache store (serve --cache-root)", ErrBadRequest)
		}
		// Restoring a volume-aware snapshot: the image carries the run's
		// exact workspace bytes, so the volume boots EMPTY (not from the
		// repo template — a template seed would merge trees and resurrect
		// files the run deleted) and is seeded from the image after the
		// container exists. An image that cannot be inspected is left to
		// Create to fail on; only a labelled snapshot takes this path.
		fromSnapshot, inspectErr := m.runtime.ImageIsSnapshot(ctx, b.image)
		if inspectErr != nil {
			return res, "", inspectErr
		}
		var hostPath string
		var mf WarmManifest
		var booted bool
		if fromSnapshot {
			hostPath, err = m.Cache.BootEmpty(b.id)
			seedFromSnapshot = true
		} else {
			hostPath, mf, booted, err = m.Cache.Boot(b.id, b.warm.Repo)
		}
		if err != nil {
			return res, "", err
		}
		res.warm = &WarmState{Repo: b.warm.Repo, Booted: booted, LockHash: mf.LockHash, RepoDir: mf.RepoDir}
		res.cacheDir = hostPath
		res.cachePath = b.warm.Path
		spec.CacheHostPath = hostPath
		spec.CachePath = b.warm.Path
	}
	releaseVolume := func() {
		if res.warm != nil {
			m.Cache.Release(b.id)
		}
	}

	// A daemon with per-run proxies and no shared one (the VM driver's)
	// gives every allowlist run a proxy of its own, extra entries or not.
	if len(b.extra) > 0 || (b.network == NetworkAllowlist && m.ProxyURL == "" && m.Egress != nil) {
		// A private proxy carrying default+extra, alive only as long as
		// this run — the entries must not leak to any other container
		// sharing the bridge. Opened last, so nothing between here and
		// Create can fail with a listener already bound.
		proxyURL, err := m.Egress.OpenFor(b.id, b.extra)
		if err != nil {
			releaseVolume()
			return res, "", fmt.Errorf("per-run egress proxy: %w", err)
		}
		spec.ProxyURL = proxyURL
	}

	if forker := m.memoryForker(); forker != nil && b.forkParent != "" {
		// A fork's child, with a driver that forks from memory: the
		// fork's image is tried (none at all boots the fork's snapshot),
		// and the disk is booted if it is not used. What a create does
		// is done around it, as for a resume below.
		res.containerID, res.resumedFrom, res.memoryNote, err = forker.RestoreFork(ctx, b.id, b.forkParent, spec, b.fork)
		if errors.Is(err, ErrNoSuchUser) && res.containerID == "" {
			m.log.Warn("image has no sandbox user; running as root", "id", b.id, "image", b.image, "user", spec.User)
			spec.User = RootUser
			res.containerID, res.resumedFrom, res.memoryNote, err = forker.RestoreFork(ctx, b.id, b.forkParent, spec, b.fork)
		}
		res.user = spec.User
		if err != nil {
			m.closeEgress(b.id)
		}
		return res, res.containerID, err
	}
	if b.memory != nil && m.MemoryImages != nil {
		// The image is tried, and the disk booted if it is not used
		// (MemoryKeeper.ResumeMemory). Exactly what a create does is done
		// around it: the fallback to root for an image without the
		// sandbox user, and the proxy given back on a failure.
		res.containerID, res.resumedFrom, res.memoryNote, err = m.MemoryImages.ResumeMemory(ctx, b.id, spec, b.memory)
		if errors.Is(err, ErrNoSuchUser) && res.containerID == "" {
			m.log.Warn("image has no sandbox user; running as root", "id", b.id, "image", b.image, "user", spec.User)
			spec.User = RootUser
			res.containerID, res.resumedFrom, res.memoryNote, err = m.MemoryImages.ResumeMemory(ctx, b.id, spec, b.memory)
		}
		res.user = spec.User
		if err != nil {
			m.closeEgress(b.id)
		}
		return res, res.containerID, err
	}
	containerID, err := m.runtime.Create(ctx, spec)
	if errors.Is(err, ErrNoSuchUser) && containerID == "" {
		// An image without the sandbox user — built before it existed, or a
		// project's own image. Root is what every run got before, so the
		// run still boots; the response and the log say which user it got.
		m.log.Warn("image has no sandbox user; running as root", "id", b.id, "image", b.image, "user", spec.User)
		spec.User = RootUser
		containerID, err = m.runtime.Create(ctx, spec)
	}
	res.user = spec.User
	if err != nil {
		if containerID == "" {
			releaseVolume()
		}
		m.closeEgress(b.id)
		return res, containerID, err
	}
	if seedFromSnapshot {
		// The restore half of a volume-aware snapshot: without this copy
		// the freshly mounted volume SHADOWS the workspace bytes the image
		// carries, and the restored run boots an empty /work. A seed
		// failure is a failed restore, not a degraded one — destroy and
		// say so, exactly like a Create failure.
		if err := m.runtime.SeedVolume(ctx, containerID, b.image, spec.CachePath); err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			cleanupErr := m.runtime.Remove(cleanupCtx, containerID)
			cancel()
			if cleanupErr == nil {
				releaseVolume()
				containerID = ""
			}
			m.closeEgress(b.id)
			return res, containerID, errors.Join(fmt.Errorf("seed restored workspace: %w", err), cleanupErr)
		}
		m.log.Info("warm volume seeded from snapshot", "id", b.id, "image", b.image, "path", spec.CachePath)
	}
	res.containerID = containerID
	return res, "", nil
}

// launch boots b and registers run under b.id as a new running run. The
// caller presets what it decides (image lineage, deadline, labels, ...);
// launch fills in what the boot decides. A boot that leaves a container
// behind is tracked for the reaper, carrying run's owned images so they
// are deleted once that container is.
func (m *Manager) launch(ctx context.Context, b bootRequest, run *Run) (*Run, error) {
	res, leftover, err := m.boot(ctx, b)
	if err != nil {
		if leftover != "" {
			m.trackRollback(b, res, leftover, run.images)
		} else {
			m.releaseImages(run.images)
		}
		return nil, err
	}
	run.ID = b.id
	run.Network = b.network
	run.User = res.user
	if run.forkView != nil && res.resumedFrom != "" {
		// How the fork's child came up: what the boot says of it, beside
		// what the fork's save said (its pause, and why it saved no
		// memory, if it did not).
		view := *run.forkView
		view.From = res.resumedFrom
		if res.memoryNote != "" {
			view.Error = res.memoryNote
		}
		run.forkView = &view
	} else if run.forkView != nil {
		view := *run.forkView
		view.From = ForkFromDisk
		run.forkView = &view
	}
	run.ContainerID = res.containerID
	if run.Warm == nil {
		run.Warm = res.warm
	}
	run.CacheDir = res.cacheDir
	run.CachePath = res.cachePath
	run.State = StateRunning
	run.env = b.env
	run.egressAllow = b.extra
	run.limits = b.limits
	run.warmReq = b.warm
	m.mu.Lock()
	if m.access != nil && run.accessEpoch == 0 {
		// A new run (a create or a fork): a fresh epoch, and a fork's
		// child has no ports of its own.
		run.accessEpoch = m.accessFloor()
	}
	run.runningSince = m.now()
	m.registerRunLocked(run)
	view := m.viewLocked(run)
	m.mu.Unlock()
	return view, nil
}

// viewLocked copies a run for a caller and stamps its usage as of now.
// Caller holds Manager.mu.
func (m *Manager) viewLocked(run *Run) *Run {
	view := *run
	running := run.runningFor
	if !run.runningSince.IsZero() {
		if stretch := m.now().Sub(run.runningSince); stretch > 0 {
			running += stretch
		}
	}
	view.Usage = RunUsage{RunningSec: int64(running / time.Second)}
	if m.UsageInterval > 0 {
		// With sampling off the usage JSON is what it always was, even
		// for a stopped run that carries totals from a life with it on.
		usageViewLocked(run, &view.Usage)
	}
	m.accessViewLocked(run, &view)
	m.memoryViewLocked(run, &view)
	m.checkpointViewLocked(run, &view)
	m.custodyViewLocked(run, &view)
	return &view
}

// Get returns a snapshot copy of the run: lease state changes replace
// the pointer under the lock, so the copy never tears under a reader.
func (m *Manager) Get(id string) (*Run, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run, ok := m.runs[id]
	if !ok {
		return nil, ErrNotFound
	}
	return m.viewLocked(run), nil
}

// GetLive is Get for callers that need the run's container: a stopped
// run is ErrStopped.
func (m *Manager) GetLive(id string) (*Run, error) {
	current, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if current.State == StateStopped {
		return nil, stoppedErr(id)
	}
	return current, nil
}

// List returns snapshot copies for the same reason as Get.
func (m *Manager) List() []*Run {
	m.mu.Lock()
	defer m.mu.Unlock()
	runs := make([]*Run, 0, len(m.runs))
	for _, run := range m.runs {
		runs = append(runs, m.viewLocked(run))
	}
	return runs
}

// Destroy removes a run. With remote storage a run this daemon has never
// heard of is looked up first, like a resume or a fork of one: a run
// stopped on another daemon is destroyed from here, through the same
// write that fences a resume.
func (m *Manager) Destroy(ctx context.Context, id string) error {
	if m.OffHost != nil {
		m.mu.Lock()
		_, known := m.runs[id]
		m.mu.Unlock()
		if !known {
			if err := m.refreshRemote(ctx, id, false, true); err != nil {
				return err
			}
		}
	}
	return m.destroyIf(ctx, id, nil)
}

// errNotDue: the reaper decided on a copy of the run, and by the time it
// acted the run had moved on (resumed, stopped, given a new deadline).
var errNotDue = errors.New("run is no longer due")

// destroyIf is Destroy, gated on due when it is given. due is evaluated on
// the live record under the lock, atomically with the admission: the reaper
// works from List copies, and a run that was resumed or stopped since the
// copy was taken must not be deleted for a deadline it no longer has.
func (m *Manager) destroyIf(ctx context.Context, id string, due func(*Run) bool) error {
	for {
		if err := m.waitCapture(ctx, id); err != nil {
			return err
		}
		if err := m.waitCheckpointAdvance(ctx, id); err != nil {
			return err
		}
		m.mu.Lock()
		current, ok := m.runs[id]
		if !ok {
			m.mu.Unlock()
			return ErrNotFound
		}
		if current.capturing || current.checkpointAdvancing {
			m.mu.Unlock()
			continue
		}
		if current.exclusive || current.removing {
			m.mu.Unlock()
			return ErrBusy
		}
		if due != nil && !due(current) {
			m.mu.Unlock()
			return errNotDue
		}
		current.removing = true
		if current.State == StateStopped {
			stopped := *current
			m.mu.Unlock()
			return m.destroyStopped(ctx, &stopped)
		}
		m.mu.Unlock()
		return m.destroyRunning(ctx, id, current)
	}
}

func (m *Manager) destroyRunning(ctx context.Context, id string, current *Run) error {
	// Its access streams end before its VM does.
	m.closeAccessRun(id, "destroyed")
	// Revoke egress immediately; keep the volume/registry until removal succeeds.
	// The port a closed proxy had does not become another run's door for
	// the run that is still being removed: under the Docker driver the
	// host firewall admits a port only while its own proxy listens, and
	// every private proxy asks for its own credential; under the VM
	// driver a proxy's port exists only inside its run's own network
	// namespace, and is not given out again while that namespace does.
	m.closeEgress(id)
	// A run that has a record in remote storage is noted as destroyed
	// before its VM goes: a daemon that dies in between must not take it
	// for a run a crash lost, and bring it back from its last stop.
	owed := m.noteRemoteGone(current)
	attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	err := m.runtime.Remove(attempt, current.ContainerID)
	m.mu.Lock()
	if err == nil {
		delete(m.runs, id)
	} else {
		current.removing = false
		if owed {
			// Still running: nothing is owed after all.
			delete(m.tombstones, id)
		}
	}
	m.mu.Unlock()
	if err != nil {
		if owed {
			m.persist()
		}
		return err
	}
	// After the manager's lock, never under it: the registry's sweep
	// asks the manager about runs, so the two locks are never nested.
	m.execLog.dropRun(id)
	m.releaseWarm(current)
	m.eraseHoldKey(id, current.remoteKID)
	m.releaseMemory(current.checkpointMemory)
	if len(current.images) > 0 || current.base != "" || len(current.checkpoints) > 0 {
		// The container is gone, so the snapshots it was created from (and any
		// local checkpoints) can go too; the registry stops listing them as owned.
		refs := append(slices.Clone(current.images), current.checkpoints...)
		refs = append(refs, current.base)
		m.releaseImages(refs)
		m.persist()
	}
	if owed {
		// Now that the run is gone, say so in remote storage.
		attempt, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		m.flushTombstones(attempt)
	}
	return nil
}

// beginCaptureFor is beginCapture, and with force it also admits a run
// whose only work in flight is recoverable execs (a fork's `force`):
// those run on in the source, and its children end the sessions they
// inherit. Writes and plain execs in flight still refuse it.
//
// Both execs and recoverableExecs are maintained atomically under
// Manager.mu by BeginExec / BeginRecoverableExec / WriteFile / finishExec,
// so there is no window in which a finishing recoverable exec can let a
// plain exec or WriteFile slip past force.
func (m *Manager) beginCaptureFor(id string, force bool) (*Run, func(), error) {
	return m.beginCaptureForCtx(context.Background(), id, force)
}

func (m *Manager) beginCaptureForCtx(ctx context.Context, id string, force bool) (*Run, func(), error) {
	if !force {
		return m.beginCaptureCtx(ctx, id)
	}
	for {
		m.mu.Lock()
		current, ok := m.runs[id]
		if !ok {
			m.mu.Unlock()
			return nil, nil, ErrNotFound
		}
		if current.State == StateStopped {
			m.mu.Unlock()
			return nil, nil, stoppedErr(id)
		}
		if current.capturing {
			wait := current.captureDone
			m.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
			continue
		}
		if current.checkpointAdvancing {
			wait := current.checkpointAdvanceDone
			m.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
			continue
		}
		if current.pendingCleanup || current.exclusive || current.removing || current.execs > current.recoverableExecs {
			m.mu.Unlock()
			return nil, nil, ErrBusy
		}
		current.exclusive = true
		snapshot := *current
		m.mu.Unlock()
		return &snapshot, func() { m.mu.Lock(); current.exclusive = false; m.mu.Unlock() }, nil
	}
}

// beginCapture excludes mutable admissions, lease takeover and teardown.
func (m *Manager) beginCapture(id string) (*Run, func(), error) {
	return m.beginCaptureCtx(context.Background(), id)
}

func (m *Manager) beginCaptureCtx(ctx context.Context, id string) (*Run, func(), error) {
	for {
		m.mu.Lock()
		current, ok := m.runs[id]
		if !ok {
			m.mu.Unlock()
			return nil, nil, ErrNotFound
		}
		if current.State == StateStopped {
			m.mu.Unlock()
			return nil, nil, stoppedErr(id)
		}
		if current.capturing {
			wait := current.captureDone
			m.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
			continue
		}
		if current.checkpointAdvancing {
			wait := current.checkpointAdvanceDone
			m.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
			continue
		}
		if current.pendingCleanup || current.exclusive || current.removing || current.execs > 0 {
			m.mu.Unlock()
			return nil, nil, ErrBusy
		}
		current.exclusive = true
		snapshot := *current
		m.mu.Unlock()
		return &snapshot, func() { m.mu.Lock(); current.exclusive = false; m.mu.Unlock() }, nil
	}
}

type freezer interface {
	Freeze(context.Context, string) error
	Thaw(string) error
}

func (m *Manager) freeze(ctx context.Context, id string) (func() error, error) {
	if f, ok := m.runtime.(freezer); ok {
		if err := f.Freeze(ctx, id); err != nil {
			return nil, err
		}
		return func() error { return f.Thaw(id) }, nil
	}
	// In-process test runtimes have no background processes.
	return func() error { return nil }, nil
}

// SnapshotRepo is the image repository all of the Docker driver's run
// snapshots live under. Other drivers name their own (SnapshotNamer).
const SnapshotRepo = "teploy-sbx-snap"

// newSnapshotRef asks the driver for the reference of a snapshot about to
// be taken; ownsSnapshotRef asks it whether a reference is one of its own.
// A runtime that is not a SnapshotNamer gets Docker's references.
func (m *Manager) newSnapshotRef() string {
	if namer, ok := m.runtime.(SnapshotNamer); ok {
		return namer.NewSnapshotRef(m.now())
	}
	return dockerSnapshotRef(m.now())
}

func (m *Manager) ownsSnapshotRef(ref string) bool {
	if namer, ok := m.runtime.(SnapshotNamer); ok {
		return namer.OwnsSnapshotRef(ref)
	}
	return ownsDockerSnapshotRef(ref)
}

// Snapshot commits a run's filesystem to a fresh snapshot image and
// returns its ref. Snapshots deliberately do NOT expire with the run —
// they exist precisely so state survives the TTL reaper (a parked agent
// run restores from one days later). Callers own deletion.
func (m *Manager) Snapshot(ctx context.Context, id string) (string, error) {
	ref, _, err := m.SnapshotRemote(ctx, id)
	return ref, err
}

// SnapshotRemote is Snapshot, and with remote storage it also uploads
// the snapshot before it answers. The upload's outcome is the second
// result (nil without remote storage); a snapshot whose upload failed
// still exists, on this host only, and is retried by the upkeep until it
// lands or SnapshotRetry passes — the answer's ID names it in remote
// storage either way, and the listing says whether it ever arrived.
func (m *Manager) SnapshotRemote(ctx context.Context, id string) (string, *SnapshotRemote, error) {
	current, release, err := m.beginCaptureCtx(ctx, id)
	if err != nil {
		return "", nil, err
	}
	held := true
	defer func() {
		if held {
			release()
		}
	}()
	ref := m.newSnapshotRef()
	if m.OffHost != nil {
		// The note is written ahead of the capture, and the write is
		// confirmed: a snapshot taken on a note that never landed would
		// be retried by nothing.
		m.mu.Lock()
		m.snapshotNotes[ref] = &snapshotNote{Ref: ref, Run: id, Tenant: current.tenant, Key: current.remoteKey, Base: current.base, Bases: cloneBases(current.remoteBases), AddedAt: m.now(), State: noteUploading}
		m.mu.Unlock()
		if err := m.persistNow(); err != nil {
			m.mu.Lock()
			delete(m.snapshotNotes, ref)
			m.mu.Unlock()
			m.persist()
			return "", nil, fmt.Errorf("registry not persisted, so the snapshot could not be retried if its upload failed: %w", err)
		}
	}
	// CachePath (not just CacheDir): a warm run's workspace lives ON the
	// mounted volume, and the snapshot must bake those bytes in or the
	// restore boots an empty workspace.
	if err := m.runtime.Snapshot(ctx, current.ContainerID, current.CachePath, ref); err != nil {
		if m.OffHost != nil {
			m.mu.Lock()
			delete(m.snapshotNotes, ref)
			m.mu.Unlock()
			m.persist()
		}
		return "", nil, err
	}
	m.log.Info("run snapshotted", "id", id, "image", ref, "warm", current.CachePath != "")
	if m.OffHost == nil {
		return ref, nil, nil
	}
	// The capture exists: the run is let go. An upload can take hours,
	// and the run is its caller's to exec in, stop, destroy or let
	// expire meanwhile. What the upload still reads on this host — the
	// snapshot, which the note keeps (a delete answers 409 while it is
	// uploading), and the previous upload its stream is sent against —
	// is pinned until it ends, whatever becomes of the run.
	unpin := m.pin(current.base)
	defer unpin()
	held = false
	release()
	return ref, m.publishSnapshot(ctx, current, ref), nil
}

// capture commits current's filesystem to a fresh snapshot ref. The
// caller holds the run's capture exclusivity (beginCapture).
func (m *Manager) capture(ctx context.Context, current *Run) (string, error) {
	ref := m.newSnapshotRef()
	// CachePath (not just CacheDir): a warm run's workspace lives ON the
	// mounted volume, and the snapshot must bake those bytes in or the
	// restore boots an empty workspace.
	if err := m.runtime.Snapshot(ctx, current.ContainerID, current.CachePath, ref); err != nil {
		return "", err
	}
	return ref, nil
}

// DeleteSnapshot removes a snapshot. Only refs in the driver's own
// snapshot namespace are deletable through the API — the daemon must never
// be usable to remove arbitrary host images or volumes. A snapshot in
// remote storage may also be named by its universal ID
// ("snapshot:<id>", the spelling the listing answers), so a snapshot can
// be deleted on a host other than the one that took it.
func (m *Manager) DeleteSnapshot(ctx context.Context, ref string) error {
	if image, _, err := m.resolveImage(ref); err == nil {
		ref = image
	}
	if !m.ownsSnapshotRef(ref) {
		return fmt.Errorf("%w: not a sandbox snapshot ref: %s", ErrBadRequest, ref)
	}
	// A snapshot the registry itself holds (a stopped run's filesystem, or
	// the image a resumed or forked run booted from) is not the caller's
	// to delete: it goes with the run that owns it. One exception, the
	// same model the create path uses: a run that booted from a CALLER's
	// snapshot holds only a local copy of something that is durable in
	// remote storage. The bucket copy is the caller's to delete now; the
	// local copy is the run's to release when it ends.
	if holder := m.imageHolder(ref); holder != "" {
		if m.OffHost == nil {
			return fmt.Errorf("%w: snapshot %s belongs to run %s; delete the run instead", ErrBusy, ref, holder)
		}
		remote, err := m.OffHost.HasRemote(ctx, ref)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
		}
		if !remote {
			// Its only copy is the one the run holds.
			return fmt.Errorf("%w: snapshot %s belongs to run %s; delete the run instead", ErrBusy, ref, holder)
		}
	}
	if m.OffHost == nil {
		if err := m.runtime.RemoveImage(ctx, ref); err != nil {
			return err
		}
		m.log.Info("snapshot deleted", "image", ref)
		return nil
	}
	// The delete is written ahead like the upload: a note in the
	// deleting state, completed by the upkeep if a crash interrupts it,
	// so no window of the delete leaks a snapshot permanently. A retry
	// in flight owns the ref for now — racing it could resurrect what
	// this call removes, so the delete is refused instead.
	m.mu.Lock()
	if note, ok := m.snapshotNotes[ref]; ok {
		switch note.State {
		case noteUploading:
			m.mu.Unlock()
			return fmt.Errorf("%w: snapshot %s is uploading to remote storage; delete it again once that has finished", ErrBusy, ref)
		case noteDeleting:
			// A delete already owed: this call finishes it.
		default:
			note.State = noteDeleting
		}
	} else {
		m.snapshotNotes[ref] = &snapshotNote{Ref: ref, State: noteDeleting, AddedAt: m.now()}
	}
	m.mu.Unlock()
	if err := m.persistNow(); err != nil {
		m.log.Error("registry not persisted; the snapshot delete is not begun, so nothing can be left half deleted", "image", ref, "error", err)
		return fmt.Errorf("registry not persisted: %w", err)
	}
	// With remote storage a snapshot may be here, there, or both. The
	// remote copy goes first: a failure then leaves the local one, and
	// the delete can be asked for again — or the upkeep finishes it.
	// A local copy a run here booted from stays with that run.
	if err := m.deleteSnapshotHeld(ctx, ref, m.imageHolder(ref) != "", false); err != nil {
		if errors.Is(err, ErrNotCallerSnapshot) {
			// Refused for good: nothing is owed, and the note written
			// ahead must not make the upkeep ask again forever.
			m.mu.Lock()
			if note, ok := m.snapshotNotes[ref]; ok && note.State == noteDeleting {
				delete(m.snapshotNotes, ref)
			}
			m.mu.Unlock()
		}
		m.persist()
		return err
	}
	m.mu.Lock()
	if note, ok := m.snapshotNotes[ref]; ok && note.State == noteDeleting {
		delete(m.snapshotNotes, ref)
	}
	m.mu.Unlock()
	m.persist()
	return nil
}

// CommitWarm hashes the run's warm volume (the lockfile set that
// exists in it) and publishes it as the repo's warm template — the
// volume-cache analog of Snapshot. Like Snapshot it records nothing
// itself: the caller's recorded step sequence is untouched. Repeated
// commits with unchanged lockfiles republish the same hash under a new
// generation (harmless; the old one is cleaned up). When the run was
// destroyed mid-copy, the volume is released here instead.
func (m *Manager) CommitWarm(ctx context.Context, id string, repo string) (result *WarmState, resultErr error) {
	if m.Cache == nil {
		return nil, fmt.Errorf("%w: this daemon has no cache store (serve --cache-root)", ErrBadRequest)
	}
	current, release, err := m.beginCaptureCtx(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	if current.CacheDir == "" {
		return nil, fmt.Errorf("%w: run %s has no warm volume", ErrBadRequest, id)
	}
	slug := current.Warm.Repo
	if repo != "" {
		if slug, err = NormalizeSlug(repo); err != nil {
			return nil, err
		}
	}
	thaw, err := m.freeze(ctx, current.ContainerID)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, thaw()) }()
	mf, err := m.Cache.CommitContext(ctx, id, slug)
	if _, getErr := m.Get(id); getErr != nil {
		// The run died while we copied from its volume; nothing can
		// release it anymore except us.
		m.Cache.Release(id)
	}
	if err != nil {
		return nil, err
	}
	m.log.Info("warm cache committed", "id", id, "repo", slug, "lockHash", mf.LockHash)
	return &WarmState{Repo: slug, Booted: current.Warm.Booted, LockHash: mf.LockHash, RepoDir: mf.RepoDir}, nil
}

// WarmHash reports the lockfile hash of the run's volume as it stands
// now — the invalidation input to compare against the template's
// manifest after a fetch/checkout.
func (m *Manager) WarmHash(id string) (result *WarmState, resultErr error) {
	if m.Cache == nil {
		return nil, fmt.Errorf("%w: this daemon has no cache store (serve --cache-root)", ErrBadRequest)
	}
	current, release, err := m.beginCapture(id)
	if err != nil {
		return nil, err
	}
	defer release()
	if current.CacheDir == "" {
		return nil, fmt.Errorf("%w: run %s has no warm volume", ErrBadRequest, id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	thaw, err := m.freeze(ctx, current.ContainerID)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, thaw()) }()
	hash, repoDir, err := m.Cache.Hash(id)
	if err != nil {
		return nil, err
	}
	return &WarmState{Repo: current.Warm.Repo, Booted: current.Warm.Booted, LockHash: hash, RepoDir: repoDir}, nil
}

// WarmManifest returns a repo's current warm manifest (ErrNotFound
// when no template exists).
func (m *Manager) WarmManifest(slug string) (*WarmManifest, error) {
	if m.Cache == nil {
		return nil, fmt.Errorf("%w: this daemon has no cache store (serve --cache-root)", ErrBadRequest)
	}
	normalized, err := NormalizeSlug(slug)
	if err != nil {
		return nil, err
	}
	mf, err := m.Cache.Manifest(normalized)
	if err != nil {
		return nil, err
	}
	return &mf, nil
}

// DropWarm removes a repo's warm template (forced invalidation).
func (m *Manager) DropWarm(slug string) error {
	if m.Cache == nil {
		return fmt.Errorf("%w: this daemon has no cache store (serve --cache-root)", ErrBadRequest)
	}
	normalized, err := NormalizeSlug(slug)
	if err != nil {
		return err
	}
	return m.Cache.Drop(normalized)
}

// Reap enforces every deadline: a running run past ExpiresAt is destroyed,
// or stopped when it asked for onExpire "stop"; a stopped run past
// RetainUntil is deleted with its snapshot. It also enforces the
// warm-cache size cap (LRU eviction runs here — the one place with a
// clock tick that is already sweeping). Called by the serve ticker and
// exposed for tests; returns how many runs it destroyed, stopped or
// deleted.
func (m *Manager) Reap(ctx context.Context) int {
	now := m.now()
	reaped := 0
	for _, current := range m.List() {
		switch {
		case current.State == StateStopped:
			if current.leftover != "" {
				m.retryLeftover(ctx, current.ID)
			}
			if current.RetainUntil == nil || current.RetainUntil.After(now) {
				continue
			}
			err := m.destroyIf(ctx, current.ID, func(live *Run) bool {
				return live.State == StateStopped && live.RetainUntil != nil && !live.RetainUntil.After(now)
			})
			switch {
			case errors.Is(err, errNotDue):
				// Resumed since the list was taken: it has a new deadline.
			case err != nil:
				m.log.Error("reap of stopped run failed", "id", current.ID, "error", err)
			default:
				m.log.Info("stopped run passed its retention and was deleted", "id", current.ID)
				reaped++
			}
		case current.ExpiresAt.After(now):
		case current.OnExpire == OnExpireStop && !current.pendingCleanup && now.Before(current.ExpiresAt.Add(StopGrace)):
			// A failed stop is retried, not turned into a destroy: the run
			// asked to keep its state, so it waits for a tick where the
			// stop succeeds — until StopGrace, when the default case below
			// destroys it like any other expired run.
			// Not published here: an upload must not hold up the
			// deadlines of the runs behind this one. The upkeep
			// started below does it.
			if m.reapStop(ctx, current.ID, now) {
				reaped++
			}
		default:
			err := m.destroyIf(ctx, current.ID, func(live *Run) bool {
				return live.State == StateRunning && !live.ExpiresAt.After(now)
			})
			switch {
			case errors.Is(err, errNotDue):
				// Stopped by a caller meanwhile: its retention governs now.
			case err != nil:
				m.log.Error("reap remove failed", "id", current.ID, "error", err)
			default:
				if current.OnExpire == OnExpireStop {
					m.log.Error("stop-on-expire run could not be stopped within the grace period and was destroyed", "id", current.ID, "grace", StopGrace.String())
				}
				reaped++
			}
		}
	}
	// Evict any paused VMs past --vm-stop-grace or under host MemAvailable
	// pressure before pool-reserve memory image eviction.
	m.EvictPaused(ctx)
	// A pool below its reserve loses memory images, the oldest stop
	// first: a cache, and the first thing to go. And the images that
	// would not go are tried again.
	m.evictMemoryUnderPressure(ctx)
	m.sweepMemoryImages(ctx)
	if m.Cache != nil {
		m.Cache.Sweep(ctx)
	}
	m.execLog.sweep(func(runID string) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, ok := m.runs[runID]
		return ok
	})
	if m.stateDirty.Load() {
		m.persist()
	}
	m.kickMaintenance()
	return reaped
}

// reapStop is the reaper's stop of a run past its deadline that asked to
// be stopped there. The reaper works from a copy; whether the run is
// still due is decided on the live record, both before its recoverable
// execs are cancelled and again with the stop's admission, so a run a
// caller stopped and resumed meanwhile (a new deadline) loses nothing.
func (m *Manager) reapStop(ctx context.Context, id string, now time.Time) bool {
	due := func(live *Run) bool { return live.State == StateRunning && !live.ExpiresAt.After(now) }
	m.cancelExecsForStop(ctx, id, due, "the run reached its deadline and is being stopped")
	_, err := m.stopIf(ctx, id, due, false, true)
	switch {
	case errors.Is(err, errNotDue), errors.Is(err, ErrStopped):
		// Stopped (and perhaps resumed) by a caller meanwhile.
		return false
	case err != nil:
		m.log.Error("reap stop failed; retrying next tick", "id", id, "error", err)
		return false
	}
	return true
}

func (m *Manager) releaseWarm(run *Run) {
	if run.CacheDir != "" && m.Cache != nil {
		m.Cache.Release(run.ID)
	}
}

// closeEgress tears down a run's private allowlist proxy. Safe on runs
// that never had one.
func (m *Manager) closeEgress(id string) {
	if m.Egress != nil {
		m.Egress.Close(id)
	}
}

// StartReaper ticks until ctx is done.
func (m *Manager) StartReaper(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.Reap(context.Background())
			}
		}
	}()
}

// Shutdown is the graceful-shutdown sweep. Runs that asked for onExpire
// "stop" are stopped, so they are in the registry file for the next
// daemon life; every other running run is destroyed. Stopped runs are
// left as they are. Stops go first: they are the ones with state to lose
// if the budget runs out.
func (m *Manager) Shutdown(ctx context.Context) {
	runs := m.List()
	for _, run := range runs {
		if run.State == StateRunning && run.OnExpire == OnExpireStop && !run.pendingCleanup {
			// Every run is stopped before any is uploaded: a stop that
			// did not happen loses the run, an upload that did not is
			// made up for at the next start.
			m.cancelExecsForStop(ctx, run.ID, nil, "the daemon is shutting down and is stopping the run")
			if _, err := m.stopIf(ctx, run.ID, nil, false, false); err != nil {
				m.log.Error("shutdown stop failed; the run's state is lost with its container", "id", run.ID, "error", err)
			}
		}
	}
	for _, run := range runs {
		if run.State == StateRunning && (run.OnExpire != OnExpireStop || run.pendingCleanup) {
			_ = m.Destroy(ctx, run.ID)
		}
	}
	// Evict all paused VMs cleanly before shutdown exits (their sealed memory
	// images and disk snapshots remain on ZFS for fast resume after restart).
	m.evictAllPaused(ctx)
	m.persist()
	if m.OffHost != nil {
		// With what is left of the budget. A stop that is not durable
		// when it runs out stays on this host and is published by the
		// next daemon life.
		m.publishPending(ctx)
	}
}

// ValidateWorkPath confines a files-API path to the workdir: relative,
// no traversal. Returns the absolute in-container path.
func ValidateWorkPath(path string) (string, error) {
	if path == "" || strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("%w: path must be relative to the workdir", ErrBadRequest)
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == ".." || segment == "" {
			return "", fmt.Errorf("%w: path escapes the workdir", ErrBadRequest)
		}
	}
	return WorkDir + "/" + path, nil
}

// Exec env bounds: an exec body is daemon-side memory and is written to a
// private env-file, so both the count and the size are capped.
const (
	maxExecEnvVars  = 64
	maxExecEnvBytes = 64 << 10
)

// ValidateExecEnv checks an exec's env: POSIX shell names, no NUL in a
// value, bounded count and size. Refused rather than silently dropped — a
// dropped variable is a command that runs with an empty value and reports
// its own confusing failure (the defect this field closes).
func ValidateExecEnv(env map[string]string) error {
	if len(env) > maxExecEnvVars {
		return fmt.Errorf("%w: env has %d variables, at most %d", ErrBadRequest, len(env), maxExecEnvVars)
	}
	total := 0
	for name, value := range env {
		if !validEnvName(name) {
			return fmt.Errorf("%w: env name %q is not a shell variable name", ErrBadRequest, name)
		}
		// The env-file format carries one NAME=VALUE per line, so a value
		// with a line break (or NUL) cannot be delivered intact: refused.
		if strings.ContainsAny(value, "\x00\n\r") {
			return fmt.Errorf("%w: env value for %s contains a NUL or line break", ErrBadRequest, name)
		}
		total += len(name) + len(value)
	}
	if total > maxExecEnvBytes {
		return fmt.Errorf("%w: env is %d bytes, at most %d", ErrBadRequest, total, maxExecEnvBytes)
	}
	return nil
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func (m *Manager) trackRollback(b bootRequest, res bootResult, containerID string, images []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.registerRunLocked(&Run{ID: b.id, Image: b.image, Network: b.network, ContainerID: containerID, Warm: res.warm, CacheDir: res.cacheDir, CachePath: res.cachePath, ExpiresAt: m.now(), State: StateRunning, OnExpire: OnExpireDestroy, limits: b.limits, images: images, pendingCleanup: true})
}
