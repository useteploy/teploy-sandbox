// Package vm is the sandbox daemon's VM driver: a run is a virtual machine
// (Cloud Hypervisor on KVM) whose disk is a ZFS volume cloned from a
// golden image, driven through an agent inside the guest (internal/guest).
//
// It implements run.Runtime, so the manager's lifecycle — create, exec,
// files, stop, resume, fork, destroy — works unchanged on top of it:
//
//	create   clone the golden snapshot (or a snapshot reference), boot it,
//	         wait for the agent
//	snapshot flush the guest, pause the VM, snapshot its volume, resume
//	remove   kill the VM, destroy its volume
//
// A run on the "allowlist" or "open" tier gets a network device (see
// network.go); a run on "none" gets none at all. There is no warm repo
// cache; see AdmitCreate for everything that is refused.
package vm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/guest"
	"github.com/useteploy/teploy-sandbox/internal/run"
)

// GoldenImage is the only `image` a create may name besides one of this
// driver's own snapshot references: the configured golden snapshot.
const GoldenImage = "golden"

// DefaultBootTimeout is how long a VM gets from process start to an
// answering agent. Generous on purpose: a nested hypervisor boots an
// order of magnitude slower than bare metal.
const DefaultBootTimeout = 120 * time.Second

const (
	// execGrace is how long a call outlives the guest-side timeout before
	// the driver gives up on a wedged guest (the Docker driver's window).
	execGrace = 30 * time.Second
	// syncTimeout bounds the guest flush before a snapshot.
	syncTimeout = 60 * time.Second
	// pauseTimeout bounds one pause or resume call to the hypervisor.
	pauseTimeout = 15 * time.Second
)

// Driver is run.Runtime on VMs.
type Driver struct {
	hypervisor Hypervisor
	volumes    *Volumes
	// network gives VMs their network devices; nil is a driver that can
	// only run the "none" tier.
	network Network
	log     *slog.Logger
	// BootTimeout bounds the wait for a new VM's agent.
	BootTimeout time.Duration
	// MaxRuns is how many VMs runs may have at once; zero is no limit.
	MaxRuns int
	// warm is the warm pool's configuration as it was given (setWarm);
	// the pool itself starts after the startup sweep (Sweep).
	warm  WarmConfig
	owner string
	// hostMemory is the host's available memory in MiB for the warm
	// pool; nil reads /proc/meminfo.
	hostMemory func() (int, error)

	mu       sync.Mutex
	machines map[string]*instance
	// creating counts creates under way, for MaxRuns.
	creating int
	pool     *warmPool
	// failedBoots is, per snapshot, what its boots that started and did
	// not come up read under the raised boot limits since its last boot
	// that did, and when the next may start.
	failedBoots map[string]bootBackoff
	// images keeps the stopped runs' memory images (nil: the driver
	// keeps none, and stops and resumes are what they were before
	// images existed).
	images *memoryImages
	// reservePercent is the share of the pool kept free: an image is
	// not saved into a pool below it, and images go from one.
	reservePercent int
	// restoreReady is how long a restored guest's agent has to answer
	// once its VM runs; 0 is restoreReadyTimeout.
	restoreReady time.Duration
	// Paused grace (M2, paused.go): when stopGrace > 0, stopped VMs stay
	// paused in d.paused (keyed by runID) until resumed, expired, or evicted
	// LRU under host MemAvailable pressure or MaxRuns demand.
	stopGrace       time.Duration
	paused          map[string]*pausedInstance
	evicting        map[string]chan struct{}
	onPausedEvicted func(runID string)
	now             func() time.Time
}

// bootBackoff is a snapshot whose last boots failed.
type bootBackoff struct {
	// read is the raised-rate bytes of its failed boots not yet charged
	// as a strike; strikes the BootReadBudgets charged.
	read    int64
	strikes int
	until   time.Time
	// last is when the last failed boot was noted.
	last time.Time
}

// Backing off the boots of one snapshot whose boots keep failing after
// reading. A boot of a snapshot (a resume or a fork) runs the tenant's
// own disk, and the tenant decides whether its agent ever starts; each
// attempt reads under the raised boot limits (diskLimits.forBoot, up to
// BootReadBudget). Repeating attempts back to back is how that would be
// made a rate. What is charged is what the back-off protects: the bytes
// failed boots read at the raised rate. A boot that was cancelled (the
// caller went away) or failed early read little and costs about
// nothing. Each BootReadBudget of them, summed over the snapshot's
// failed boots since its last boot that came up, is a strike: the next
// boot waits bootBackoffBase, doubling with each further strike up to
// bootBackoffMax. One boot that comes up, by anyone, clears it. The
// snapshot is the unit, so every caller that boots a shared snapshot
// waits with the one whose boots failed.
//
// This does not make a read limit below the defaults a cap on a caller
// who can create runs freely: every boot that comes up read at up to the
// default rate until its agent answered, so a create/destroy loop reads
// at that rate for each VM booting at once, which only --vm-max-runs
// bounds. A host-wide budget for raised boots is a follow-up (see
// AUDIT_OPEN.md).
const (
	bootBackoffBase = 10 * time.Second
	bootBackoffMax  = 5 * time.Minute
)

// bootWait is how long a boot from ref has to wait still.
func (d *Driver) bootWait(ref string, now time.Time) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if failed, ok := d.failedBoots[ref]; ok && now.Before(failed.until) {
		return failed.until.Sub(now)
	}
	return 0
}

// noteBoot records how a boot from ref that started ended, and what it
// read under the raised boot limits.
func (d *Driver) noteBoot(ref string, ok bool, read int64, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ok {
		delete(d.failedBoots, ref)
		return
	}
	if d.failedBoots == nil {
		d.failedBoots = map[string]bootBackoff{}
	}
	// A snapshot that has not failed for a long while, and does not
	// have to wait, starts again from nothing.
	for other, failed := range d.failedBoots {
		if now.Sub(failed.last) > bootBackoffMax && !now.Before(failed.until) {
			delete(d.failedBoots, other)
		}
	}
	failed := d.failedBoots[ref]
	failed.last = now
	failed.read += max(read, 0)
	if failed.read >= BootReadBudget {
		failed.read = 0
		failed.strikes++
		failed.until = now.Add(min(bootBackoffBase<<min(failed.strikes-1, 10), bootBackoffMax))
	}
	d.failedBoots[ref] = failed
}

// instance is one run's VM, under the VM's name.
type instance struct {
	machine Machine
	// env is the run's create-time environment, laid under every exec's.
	env map[string]string
	// network is the name the run's place in the network is under: the
	// run's own container name, which is the VM's name unless the VM came
	// from the warm pool.
	network string
	// mac is the address of the VM's network device inside the guest (""
	// with none), configMAC is the MAC held in the hypervisor's VmConfig
	// (which equals mac for a booted VM and keeps the saved VmConfig MAC
	// across memory restores/forks), and cpus and memoryMB its size: what
	// a memory image of it records.
	mac            string
	configMAC      string
	cpus, memoryMB int
}

var (
	_ run.Runtime          = (*Driver)(nil)
	_ run.SnapshotNamer    = (*Driver)(nil)
	_ run.CreateAdmitter   = (*Driver)(nil)
	_ run.DiskReporter     = (*Driver)(nil)
	_ run.DiskCheckpointer = (*Driver)(nil)
)

// NewDriver assembles a driver from its parts.
func NewDriver(hypervisor Hypervisor, volumes *Volumes, log *slog.Logger) *Driver {
	return &Driver{
		hypervisor:  hypervisor,
		volumes:     volumes,
		log:         log,
		BootTimeout: DefaultBootTimeout,
		machines:    make(map[string]*instance),
	}
}

func unsupported(format string, args ...any) error {
	return fmt.Errorf("%w: the vm driver %s", run.ErrBadRequest, fmt.Sprintf(format, args...))
}

// AdmitCreate refuses, before anything is allocated, every create this
// slice cannot honour. Nothing here is silently degraded: a run that asked
// for egress and got none, or asked for a warm volume and got an empty
// directory, would fail later and somewhere less obvious.
func (d *Driver) AdmitCreate(req run.CreateRequest) error {
	network, err := run.ParseNetwork(req.Network)
	if err != nil {
		return err
	}
	if network != run.NetworkNone && d.network == nil {
		return unsupported("has no guest networking on this daemon: only network \"none\" is available, got %q", network)
	}
	if req.Warm != nil {
		return unsupported("has no warm repo cache yet")
	}
	if req.Limits != nil && req.Limits.Pids > 0 {
		return unsupported("cannot enforce limits.pids: a run is a whole VM, bounded by its memory and CPUs")
	}
	if req.Image != GoldenImage && !d.volumes.OwnsRef(req.Image) {
		return unsupported("boots its golden image (image %q) or one of its own snapshots; %q is neither", GoldenImage, req.Image)
	}
	// A daemon that is full says so here, before the run is given a
	// proxy and a place in the network only to have both taken down
	// again: a caller that keeps asking a full daemon costs it nothing
	// but the answer. Create decides (admit); this is the same question
	// asked early.
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.activeFullLocked()
}

// checkCreate refuses a create this driver cannot honour, before
// anything is allocated, and returns the port of an allowlist run's
// proxy.
func (d *Driver) checkCreate(spec run.CreateSpec) (int, error) {
	networked := spec.Network != "" && spec.Network != run.NetworkNone
	proxyPort := 0
	switch {
	case networked && d.network == nil:
		return 0, unsupported("has no guest networking on this daemon: only network \"none\" is available, got %q", spec.Network)
	case networked && spec.Network != run.NetworkAllowlist && spec.Network != run.NetworkOpen:
		return 0, unsupported("has no network tier %q", spec.Network)
	case spec.CacheHostPath != "" || spec.CachePath != "":
		return 0, unsupported("has no warm repo cache yet")
	case !spec.IsRoot():
		// Every command runs as root in the guest in this slice. This is
		// the answer the manager turns into its documented root fallback.
		return 0, fmt.Errorf("%w %q: the vm driver runs every command as root", run.ErrNoSuchUser, spec.User)
	case spec.MemoryMB <= 0:
		return 0, unsupported("needs a memory limit")
	case spec.Image != GoldenImage && !d.volumes.OwnsRef(spec.Image):
		return 0, unsupported("boots its golden image (image %q) or one of its own snapshots; %q is neither", GoldenImage, spec.Image)
	}
	if spec.Network == run.NetworkAllowlist {
		// The proxy is the tier: without one there is nothing to admit
		// the run to, and it would be a run on "none" that says otherwise.
		var err error
		if proxyPort, err = d.proxyPort(spec.ProxyURL); err != nil {
			return 0, err
		}
	}
	return proxyPort, nil
}

// activeFullLocked is ErrAtCapacity when active (non-evictable) VMs already
// fill MaxRuns. Paused VMs in stop grace are evictable and yield in admitFor.
func (d *Driver) activeFullLocked() error {
	if has := len(d.machines) + d.creating; d.MaxRuns > 0 && has >= d.MaxRuns {
		return fmt.Errorf("%w: this daemon runs at most %d VMs at once (--vm-max-runs), and has %d", run.ErrAtCapacity, d.MaxRuns, has)
	}
	return nil
}

// fullLocked is ErrAtCapacity when runs have as many VMs as they may.
func (d *Driver) fullLocked() error {
	if has := len(d.machines) + len(d.paused) + d.creating; d.MaxRuns > 0 && has >= d.MaxRuns {
		return fmt.Errorf("%w: this daemon runs at most %d VMs at once (--vm-max-runs), and has %d", run.ErrAtCapacity, d.MaxRuns, has)
	}
	return nil
}

// NewSnapshotRef mints the reference the next snapshot is stored under: a
// ZFS snapshot name in this driver's pool.
func (d *Driver) NewSnapshotRef(now time.Time) string {
	return d.volumes.NewRef(strings.ToLower(run.NewULID(now)))
}

// OwnsSnapshotRef reports whether ref is a reference this driver minted.
func (d *Driver) OwnsSnapshotRef(ref string) bool { return d.volumes.OwnsRef(ref) }

func (d *Driver) instance(containerID string) (*instance, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	current, ok := d.machines[containerID]
	if !ok {
		return nil, fmt.Errorf("no vm for %s", containerID)
	}
	select {
	case <-current.machine.Exited():
		return nil, fmt.Errorf("the vm for %s is no longer running (it shut down or crashed)", containerID)
	default:
	}
	return current, nil
}

// instanceOrPaused returns the active instance for containerID, or a paused
// instance in stop grace if one matches (used by SampleUsage on stop).
func (d *Driver) instanceOrPaused(containerID string) (*instance, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if current, ok := d.machines[containerID]; ok {
		select {
		case <-current.machine.Exited():
			return nil, fmt.Errorf("the vm for %s is no longer running (it shut down or crashed)", containerID)
		default:
			return current, nil
		}
	}
	for _, p := range d.paused {
		if p.containerID == containerID {
			return p.inst, nil
		}
	}
	return nil, fmt.Errorf("no vm for %s", containerID)
}

// vcpus maps the request's CPU limit to whole virtual CPUs. A VM cannot
// have a fraction of one, so a fractional limit is rounded up.
func vcpus(limit float64) int {
	if limit <= 1 {
		return 1
	}
	return int(math.Ceil(limit))
}

// Create gives a run its VM and hands it over. A fresh run on the golden
// image whose size the warm pool keeps takes a VM that was booted ahead of
// time; every other create (the pool is empty or off, the size is not
// kept, or the run boots its own disk: a resume or a fork) boots one. From
// then on the two are the same: the VM is claimed for the run, which is
// where everything that belongs to the run happens (its network device,
// its guest's network and clock), and nothing of that is done before. A
// pool VM that is killed while it is claimed is given back and replaced,
// once, by a VM booted for the run, under the same admission (deadClaim).
//
// The returned container ID is the VM's name: the spec's name for a VM
// booted here, the pool's name for one taken from it (its volume, cgroup,
// device node and runtime dir are already called that, and none of them
// is renamed under a running hypervisor). A non-empty ID alongside an
// error means something of that name could not be cleaned up (the Runtime
// contract).
func (d *Driver) Create(ctx context.Context, spec run.CreateSpec) (string, error) {
	proxyPort, err := d.checkCreate(spec)
	if err != nil {
		return "", err
	}
	ref := ""
	if spec.Image != GoldenImage {
		ref = spec.Image
	}
	admitted, err := d.admitFor(ctx, spec.Name, spec.MemoryMB)
	if err != nil {
		return "", err
	}
	defer admitted()

	cpus := vcpus(spec.CPUs)
	start := time.Now()
	name, source := spec.Name, sourceBoot
	var machine Machine
	pool := d.warmPool()
	if pool != nil && ref == "" {
		if warm := pool.take(cpus, spec.MemoryMB); warm != nil {
			name, machine, source = warm.name, warm.machine, sourcePool
			// The refill, once this claim is done with the CPU.
			defer pool.poke()
		}
	}
	for {
		if machine == nil {
			name = spec.Name
			booting := pool.coldBoot()
			var leftover bool
			machine, leftover, err = d.boot(ctx, name, ref, cpus, spec.MemoryMB)
			booting()
			if errors.Is(err, ErrNoSnapshot) {
				err = fmt.Errorf("%w: %v", run.ErrBadRequest, err)
			}
			if err != nil {
				if !leftover {
					return "", err
				}
				if machine != nil {
					// Tracked, so the Remove the manager retries finds it.
					d.track(name, &instance{machine: machine, network: spec.Name})
				}
				return name, err
			}
		}
		booted := time.Since(start)

		// From here the VM is this run's, and only this run's: a VM that
		// was claimed is never handed to another run, nor put back in the
		// pool.
		env, mac, err := d.claim(ctx, name, machine, spec, proxyPort)
		if err == nil {
			if source == sourcePool {
				pool.claimed()
			}
			d.track(name, &instance{machine: machine, env: env, network: spec.Name, mac: mac, configMAC: mac, cpus: cpus, memoryMB: spec.MemoryMB})
			d.log.Info("vm handed to its run", "name", name, "run", spec.Name, "from", source, "tier", spec.Network,
				"vm", booted.String(), "total", time.Since(start).String())
			return name, nil
		}
		// Rollbacks run under a deadline of their own: the request's may be
		// what just expired. It starts here, where the rollback does, and
		// not where the create did: a boot may take longer than the whole
		// of it (BootTimeout), and a rollback whose deadline had passed
		// before it began would give nothing back.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		// At most twice: a create claims at most two VMs.
		defer cancel()
		if source == sourcePool {
			// Before anything is removed: a discard kills the machine, and
			// a VM the discard killed is not one that died under its claim.
			replace, cleanupErr := d.deadClaim(ctx, cleanupCtx, pool, name, machine, spec, err)
			if cleanupErr != nil {
				d.track(name, &instance{machine: machine, network: spec.Name})
				return name, errors.Join(err, cleanupErr)
			}
			if replace {
				// Once: a VM booted for the run is not from the pool, and
				// a create whose own VM dies fails like any other.
				machine, source = nil, sourceReplacement
				continue
			}
		}
		if cleanupErr := d.discard(cleanupCtx, name, machine, spec.Name); cleanupErr != nil {
			d.track(name, &instance{machine: machine, network: spec.Name})
			return name, errors.Join(err, cleanupErr)
		}
		return "", err
	}
}

// rollbackTimeout bounds giving back a VM whose claim failed. A
// variable for the tests, which make one rollback outlast it.
var rollbackTimeout = 30 * time.Second

// Where a run's VM came from, as the log says it.
const (
	sourceBoot        = "boot"
	sourcePool        = "warm pool"
	sourceReplacement = "boot, the pool's VM having died"
)

// claimDeathGrace is how long a claim that lost its VM's sockets waits for
// the VM's process to be reaped before it decides the VM lives. A dead
// hypervisor's sockets fail at once, but its exit is only seen once the
// process has been waited for and its output pipes drained.
const claimDeathGrace = 1500 * time.Millisecond

// deadClaim is the answer to a pool VM whose claim failed with claimErr:
// whether the create boots a VM of its own instead, having given back
// everything of the dead one. It is yes only when the VM's process was
// killed from outside (KilledFromOutside: the OOM killer, an operator),
// which is no fault of the run's and would not happen to a VM booted for
// it; and only while the caller still waits. A VM that died of its claim
// (its hypervisor refused a system call of the hot-plug, its guest
// panicked bringing up the device, it powered off) would die the same way
// booted for the run, and is reported, not replaced. Every death at a
// claim counts in the pool's backoff, as one in the pool does.
//
// A non-nil error means the dead VM could not be given back; the caller
// tracks it, and replace is false.
func (d *Driver) deadClaim(ctx, cleanupCtx context.Context, pool *warmPool, name string, machine Machine, spec run.CreateSpec, claimErr error) (replace bool, err error) {
	wait := time.Duration(0)
	var unreachable *vmUnreachable
	if ctx.Err() == nil && errors.As(claimErr, &unreachable) {
		wait = claimDeathGrace
	}
	if !exitedWithin(cleanupCtx, machine, wait) {
		return false, nil
	}
	exit := machine.Exit()
	deaths := pool.diedAtClaim()
	attrs := []any{"name", name, "run", spec.Name, "tier", spec.Network, "exit", exit.String(), "inARow", deaths,
		"error", claimErr.Error(), "diagnostics", machine.Diagnostics()}
	switch {
	case !exit.KilledFromOutside():
		d.log.Error("vm warm pool: a VM died of its claim; the create fails, and the pool backs off", attrs...)
		return false, nil
	case ctx.Err() != nil:
		d.log.Warn("vm warm pool: a VM was killed under its claim, and its create was given up; not booting another", attrs...)
		return false, nil
	}
	d.log.Warn("vm warm pool: a VM was killed under its claim; booting one for the run", attrs...)
	return true, d.unclaim(cleanupCtx, name, machine, spec.Name)
}

// exitedWithin reports whether machine's process is gone, waiting up to
// wait (and no longer than ctx) for it to be seen so.
func exitedWithin(ctx context.Context, machine Machine, wait time.Duration) bool {
	select {
	case <-machine.Exited():
		return true
	default:
	}
	if wait <= 0 {
		return false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-machine.Exited():
		return true
	case <-timer.C:
	case <-ctx.Done():
	}
	return false
}

// unclaim gives back everything of a VM that died under its claim: its
// confinement (Kill releases the cgroup, UID and device node once the
// process is gone), its network device and its volume. What is the run's
// stays for the VM that replaces it: its place in the network, where an
// allowlist run's proxy listens (Unplug), and the proxy itself, which the
// manager holds.
func (d *Driver) unclaim(ctx context.Context, name string, machine Machine, network string) error {
	if err := d.kill(ctx, name, machine); err != nil {
		return err
	}
	if d.network != nil {
		if err := d.network.Unplug(ctx, network); err != nil {
			return fmt.Errorf("take back the network device of %s: %w", network, err)
		}
	}
	if err := d.volumes.RemoveRun(ctx, name); err != nil {
		return fmt.Errorf("remove volume of %s: %w", name, err)
	}
	return nil
}

// vmUnreachable is a claim that failed because the VM's process did not
// answer at all (its sockets refused or broke), as opposed to one that
// answered no: the first is what a VM that just died looks like.
type vmUnreachable struct{ err error }

func (e *vmUnreachable) Error() string { return e.err.Error() }
func (e *vmUnreachable) Unwrap() error { return e.err }

// admitFor makes room among any LRU paused VMs (for MaxRuns and MemAvailable)
// before admitting a new VM create/restore. A VM a run has, a paused VM in
// grace, and one that could not be removed all count against MaxRuns.
func (d *Driver) admitFor(ctx context.Context, name string, memoryMB int) (func(), error) {
	d.makePausedRoom(ctx, "", MemoryLimitMB(memoryMB), true, "making room for incoming VM")
	for {
		d.mu.Lock()
		if _, exists := d.machines[name]; exists {
			d.mu.Unlock()
			return nil, fmt.Errorf("a vm named %s already exists", name)
		}
		for _, p := range d.paused {
			if p.containerID == name {
				d.mu.Unlock()
				return nil, fmt.Errorf("a vm named %s already exists", name)
			}
		}
		if err := d.fullLocked(); err != nil {
			hasPaused := len(d.paused) > 0
			d.mu.Unlock()
			if hasPaused {
				if _, _, ok := d.evictOldestPaused(ctx, "", "making room for incoming VM"); ok {
					continue
				}
			}
			return nil, err
		}
		d.creating++
		d.mu.Unlock()
		return func() {
			d.mu.Lock()
			d.creating--
			d.mu.Unlock()
		}, nil
	}
}

func (d *Driver) track(name string, current *instance) {
	d.mu.Lock()
	d.machines[name] = current
	d.mu.Unlock()
}

// boot clones a VM's volume (from the golden snapshot, or from ref) and
// boots it with nothing of a run's: no network device, no environment,
// nothing run in its guest. It returns once the guest's agent answers. On
// failure everything is given back, and leftover says when something could
// not be: then machine is the VM if one was started, and the volume is
// still called name.
func (d *Driver) boot(ctx context.Context, name, ref string, cpus, memoryMB int) (machine Machine, leftover bool, err error) {
	if ref != "" {
		if wait := d.bootWait(ref, time.Now()); wait > 0 {
			return nil, false, fmt.Errorf("%w: boots of %s that did not come up have read %d MiB or more under the raised boot limits; the next may start in %s", run.ErrAtCapacity, ref, BootReadBudget>>20, wait.Round(time.Second))
		}
	}
	device, err := d.volumes.CreateRun(ctx, name, ref)
	if err != nil {
		return nil, false, err
	}
	machine, err = d.hypervisor.Start(ctx, MachineConfig{Name: name, Disk: device, CPUs: cpus, MemoryMB: memoryMB})
	if err == nil {
		if err = d.waitReady(ctx, machine); err != nil {
			err = fmt.Errorf("vm %s did not come up: %w", name, err)
		} else if err = machine.Booted(); err != nil {
			err = fmt.Errorf("vm %s: the run's disk limits: %w", name, err)
		}
		if ref != "" {
			var read int64
			if err != nil {
				read = machine.BootRead()
			}
			d.noteBoot(ref, err == nil, read, time.Now())
		}
	}
	if err == nil {
		return machine, false, nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var cleanupErr error
	if machine != nil {
		cleanupErr = d.kill(cleanupCtx, name, machine)
	}
	if cleanupErr == nil {
		cleanupErr = d.volumes.RemoveRun(cleanupCtx, name)
	}
	if cleanupErr != nil {
		return machine, true, errors.Join(err, cleanupErr)
	}
	return nil, false, err
}

// kill ends a VM's process and, once it is gone, lets its memory images
// go: an image the VM was restored from loses the hold its mapping was,
// and what the VM still owed for its images — a destroy, a close,
// refused while it lived — is tried again. That is done synchronously
// (memoryImages.vmGone), so a VM's removal waits for its own images'
// destroys and closes, and for nothing of another VM's: those are the
// sweep's.
func (d *Driver) kill(ctx context.Context, name string, machine Machine) error {
	if err := machine.Kill(ctx); err != nil {
		return err
	}
	if d.images != nil {
		d.images.vmGone(context.WithoutCancel(ctx), name)
	}
	return nil
}

// claim makes a booted VM the run's: its network device on the run's tier
// in the run's own network namespace, handed to the running hypervisor;
// then, in the guest, the clock and the device's address and routes. It
// returns the environment every exec of the run starts from.
func (d *Driver) claim(ctx context.Context, name string, machine Machine, spec run.CreateSpec, proxyPort int) (map[string]string, string, error) {
	var guestNet *GuestNetwork
	var attachTook, guestTook time.Duration
	if spec.Network == run.NetworkAllowlist || spec.Network == run.NetworkOpen {
		start := time.Now()
		var err error
		if guestNet, err = d.network.Attach(ctx, spec.Name, spec.Network, proxyPort); err != nil {
			return nil, "", fmt.Errorf("network device for %s: %w", spec.Name, err)
		}
		err = machine.AddNet(ctx, guestNet.Tap, guestNet.MAC)
		// The hypervisor has its own copy now, or never will. The tap
		// lives exactly as long as a process holds it, and the daemon
		// must not be one of them.
		_ = guestNet.Tap.Close()
		attachTook = time.Since(start)
		if err != nil {
			err = fmt.Errorf("vm %s: %w", name, err)
			var refused *hypervisorRefusal
			if !errors.As(err, &refused) {
				err = &vmUnreachable{err}
			}
			return nil, "", err
		}
	}
	start := time.Now()
	if err := prepareGuest(ctx, machine, guestNet); err != nil {
		return nil, "", fmt.Errorf("vm %s: %w", name, err)
	}
	guestTook = time.Since(start)
	env := createEnv(spec, proxyPort)
	if guestNet != nil {
		d.log.Info("vm network device ready", "name", name, "run", spec.Name, "tier", spec.Network, "address", guestNet.Address.String(),
			"hostSetup", attachTook.String(), "guestSetup", guestTook.String())
		return env, guestNet.MAC, nil
	}
	return env, "", nil
}

// createEnv is the environment every exec of the run starts from: the
// run's own, with the proxy's variables under it for an allowlist run
// (the caller's own may override them, as with Docker).
func createEnv(spec run.CreateSpec, proxyPort int) map[string]string {
	env := maps.Clone(spec.Env)
	if spec.Network == run.NetworkAllowlist {
		if env == nil {
			env = map[string]string{}
		}
		maps.Copy(env, proxyEnv(spec.ProxyURL))
		maps.Copy(env, spec.Env)
	}
	return env
}

// discard removes a VM that is not, or no longer, a run's: its process,
// the network place made for the run it was meant for (network, which may
// be ""), and its volume. It can be repeated.
func (d *Driver) discard(ctx context.Context, name string, machine Machine, network string) error {
	if machine != nil {
		if err := d.kill(ctx, name, machine); err != nil {
			return err
		}
	}
	if d.network != nil && network != "" {
		if err := d.network.Detach(ctx, network); err != nil {
			return fmt.Errorf("remove network device of %s: %w", network, err)
		}
	}
	if err := d.volumes.RemoveRun(ctx, name); err != nil {
		return fmt.Errorf("remove volume of %s: %w", name, err)
	}
	return nil
}

// proxyPort is the port of an allowlist run's proxy, which must listen on
// the address guests reach the host at.
func (d *Driver) proxyPort(proxyURL string) (int, error) {
	if proxyURL == "" {
		return 0, unsupported("has no egress proxy on this daemon, so network \"allowlist\" is unavailable")
	}
	parsed, err := url.Parse(proxyURL)
	if err != nil {
		return 0, fmt.Errorf("egress proxy URL: %w", err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("the egress proxy URL names no port")
	}
	if gateway := d.network.Gateway().String(); parsed.Hostname() != gateway {
		return 0, fmt.Errorf("the egress proxy listens on %s, which no guest can reach (a guest reaches its proxy at %s)", parsed.Hostname(), gateway)
	}
	return port, nil
}

// guestSetupTimeout bounds the guest's own setup.
const guestSetupTimeout = 30 * time.Second

// guestSetupMark is the first line of the script every guest runs once
// its agent answers.
const guestSetupMark = "# teploy-sandbox guest setup"

// guestSetupScript is what a guest runs, as root, before it is handed to
// its run: set the clock, and bring up its network device if it has one.
func guestSetupScript(now time.Time, network *GuestNetwork) string {
	// A guest has no clock of its own to read at boot (and a resumed one
	// would be as old as its snapshot); with the wrong date no TLS
	// certificate verifies. Best effort: a guest without a working `date`
	// keeps the clock it has.
	script := fmt.Sprintf("%s\ndate -u -s @%d >/dev/null 2>&1 || true\n", guestSetupMark, now.Unix())
	if network != nil {
		script += guestNetScript(network)
	}
	return script
}

// prepareGuest runs the guest's setup. The network part must succeed: a
// run is not handed over with a device its guest could not bring up. The
// host does not depend on it either way: what a guest may send is decided
// at its tap, whatever it configures.
func prepareGuest(ctx context.Context, machine Machine, network *GuestNetwork) error {
	ctx, cancel := context.WithTimeout(ctx, guestSetupTimeout+execGrace)
	defer cancel()
	var stdout, stderr strings.Builder
	code, timedOut, err := machine.Agent().Exec(ctx, guestSetupScript(time.Now(), network), "/", nil, guestSetupTimeout, &stdout, &stderr)
	switch {
	case err != nil:
		// The agent's answer is an exit code: no answer is the VM's
		// process failing to answer.
		return &vmUnreachable{fmt.Errorf("guest setup: %w", err)}
	case timedOut:
		return errors.New("guest setup: the guest did not finish in time")
	case code != 0:
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 512 {
			detail = detail[len(detail)-512:]
		}
		if network == nil {
			return fmt.Errorf("guest setup: exit %d: %s", code, detail)
		}
		return fmt.Errorf("configure the guest's network device (the image needs iproute2): exit %d: %s", code, detail)
	}
	return nil
}

// waitReady pings the agent until it answers, the VM dies or the boot
// timeout passes.
func (d *Driver) waitReady(ctx context.Context, machine Machine) error {
	timeout := d.BootTimeout
	if timeout <= 0 {
		timeout = DefaultBootTimeout
	}
	return d.waitAgent(ctx, machine, timeout, pingTimeout)
}

// pingTimeout bounds one ping to a booting guest's agent.
const pingTimeout = 2 * time.Second

// waitAgent is waitReady with its own timeout. unanswered, when given, is
// told of each ping that was not answered, and how long it took: for a
// guest that is expected to answer at once (a restored one), where every
// unanswered ping is time lost.
func (d *Driver) waitAgent(ctx context.Context, machine Machine, timeout, ping time.Duration, unanswered ...func(err error, took time.Duration)) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	for {
		attempt, cancelAttempt := context.WithTimeout(ctx, ping)
		began := time.Now()
		_, err := machine.Agent().Ping(attempt)
		cancelAttempt()
		if err == nil {
			return nil
		}
		last = err
		for _, tell := range unanswered {
			tell(err, time.Since(began))
		}
		select {
		case <-machine.Exited():
			return fmt.Errorf("the hypervisor exited during boot (%s)", machine.Diagnostics())
		case <-ctx.Done():
			return fmt.Errorf("guest agent not reachable within %s: %v (%s)", timeout, last, machine.Diagnostics())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (d *Driver) Exec(ctx context.Context, containerID, cmd, cwd string, env map[string]string, timeout time.Duration, stdout, stderr io.Writer) (int, bool, error) {
	current, err := d.instance(containerID)
	if err != nil {
		return -1, false, err
	}
	runCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, timeout+execGrace)
		defer cancel()
	}
	dir := run.WorkDir
	if cwd != "" {
		dir = cwd
	}
	merged := current.env
	if len(env) > 0 {
		merged = maps.Clone(current.env)
		if merged == nil {
			merged = make(map[string]string, len(env))
		}
		maps.Copy(merged, env)
	}
	code, timedOut, err := current.machine.Agent().Exec(runCtx, cmd, dir, merged, timeout, stdout, stderr)
	if timeout > 0 && ctx.Err() == nil && runCtx.Err() == context.DeadlineExceeded {
		// The guest enforces the deadline itself; getting here means it
		// did not answer for the whole grace window on top. Reported as
		// the timeout it is, and the run's own lifecycle deals with a
		// wedged guest.
		return -1, true, nil
	}
	return code, timedOut, err
}

func (d *Driver) WriteFile(ctx context.Context, containerID, path string, data io.Reader) error {
	current, err := d.instance(containerID)
	if err != nil {
		return err
	}
	return current.machine.Agent().WriteFile(ctx, path, data)
}

func (d *Driver) ReadFile(ctx context.Context, containerID, path string) ([]byte, error) {
	current, err := d.instance(containerID)
	if err != nil {
		return nil, err
	}
	return current.machine.Agent().ReadFile(ctx, path)
}

// portConnector is an agent that opens streams to guest ports (guest
// protocol version 2): *guest.Client.
type portConnector interface {
	Connect(ctx context.Context, port int) (net.Conn, error)
}

// DialPort opens a byte stream to a TCP port on the run's guest loopback,
// through the guest agent over vsock: no route, tap, firewall rule or
// connection tracking entry is involved, so it works on every network
// tier, "none" included. Each stream is its own vsock connection.
func (d *Driver) DialPort(ctx context.Context, containerID string, port int) (net.Conn, error) {
	current, err := d.instance(containerID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", run.ErrStopped, err)
	}
	connector, ok := current.machine.Agent().(portConnector)
	if !ok {
		return nil, run.ErrUnsupportedDriver
	}
	conn, err := connector.Connect(ctx, port)
	switch {
	case err == nil:
		return conn, nil
	case guest.IsCode(err, guest.CodeRefused):
		return nil, fmt.Errorf("%w: %v", run.ErrPortRefused, err)
	case guest.IsCode(err, guest.CodeUnsupportedVersion):
		return nil, fmt.Errorf("%w: the agent is older than guest protocol version 2; rebuild the golden image (scripts/build-golden.sh) with this release's teploy-guestd", run.ErrGuestAgent)
	case guest.IsCode(err, guest.CodeBusy):
		return nil, fmt.Errorf("%w: %v", run.ErrGuestAgent, err)
	default:
		return nil, fmt.Errorf("%w: %v", run.ErrGuestAgent, err)
	}
}

// Remove kills the run's VM and destroys its volume. Removing something
// already gone succeeds, so a retry after a half-failed attempt converges.
func (d *Driver) Remove(ctx context.Context, containerID string) error {
	d.mu.Lock()
	current := d.machines[containerID]
	d.mu.Unlock()
	var machine Machine
	network := containerID
	if current != nil {
		machine, network = current.machine, current.network
	}
	if err := d.discard(ctx, containerID, machine, network); err != nil {
		return err
	}
	d.mu.Lock()
	if d.machines[containerID] == current {
		delete(d.machines, containerID)
	}
	d.mu.Unlock()
	return nil
}

// Snapshot captures the run's disk into imageRef, a reference from
// NewSnapshotRef. The guest flushes its filesystems first; the VM is then
// paused only for the instant the snapshot is taken, so what is captured
// is the disk as of one moment — what a power cut at that moment would
// leave, with everything written before the flush guaranteed to be there.
//
// A run whose VM is gone (the guest powered off, the hypervisor crashed,
// or a Remove killed it and then could not destroy the volume) still has
// its disk, and that disk is captured as it is: nothing writes to it any
// more, so there is nothing to flush or pause. Without this a stop that
// failed half way could never be retried, and the run could only be
// destroyed.
func (d *Driver) Snapshot(ctx context.Context, containerID, volumePath, imageRef string) error {
	if volumePath != "" {
		return unsupported("has no warm volumes to capture")
	}
	_, err := d.CheckpointSnapshot(ctx, containerID, imageRef)
	return err
}

// DiskWrittenSince implements run.DiskCheckpointer: bytes written to the run's
// ZFS volume since snapshotRef (or since its origin when snapshotRef is "").
func (d *Driver) DiskWrittenSince(ctx context.Context, containerID, snapshotRef string) (int64, error) {
	if _, err := d.instance(containerID); err != nil {
		return 0, err
	}
	return d.volumes.WrittenSince(ctx, containerID, snapshotRef)
}

// CheckpointSnapshot implements run.DiskCheckpointer: flushes the guest, pauses
// the VM, captures its ZFS disk snapshot into imageRef, and resumes the VM,
// returning the measured pause duration.
func (d *Driver) CheckpointSnapshot(ctx context.Context, containerID, imageRef string) (time.Duration, error) {
	d.mu.Lock()
	current, ok := d.machines[containerID]
	d.mu.Unlock()
	if !ok {
		return 0, fmt.Errorf("no vm for %s", containerID)
	}
	select {
	case <-current.machine.Exited():
		return 0, d.volumes.Capture(ctx, containerID, imageRef, func() (func() error, error) {
			return func() error { return nil }, nil
		})
	default:
	}
	syncCtx, cancel := context.WithTimeout(ctx, syncTimeout)
	err := current.machine.Agent().Sync(syncCtx)
	cancel()
	if err != nil {
		return 0, fmt.Errorf("flush guest filesystems: %w", err)
	}
	var (
		pausedAt time.Time
		pauseDur time.Duration
	)
	resume := func() error {
		// Detached from the request: a paused VM that is never resumed
		// is a hung run, whatever happened to the caller.
		resumeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pauseTimeout)
		defer cancel()
		err := current.machine.Resume(resumeCtx)
		if !pausedAt.IsZero() {
			pauseDur = time.Since(pausedAt)
		}
		if err != nil {
			return fmt.Errorf("resume vm after snapshot: %w", err)
		}
		return nil
	}
	err = d.volumes.Capture(ctx, containerID, imageRef, func() (func() error, error) {
		pauseCtx, cancel := context.WithTimeout(ctx, pauseTimeout)
		defer cancel()
		pausedAt = time.Now()
		if err := current.machine.Pause(pauseCtx); err != nil {
			// A pause that reports failure may still have happened: the
			// request can end, or time out, after the hypervisor acted on
			// it. Resuming a VM that is not paused is refused and harmless,
			// so the answer does not matter.
			_ = resume()
			return nil, fmt.Errorf("pause vm: %w", err)
		}
		return resume, nil
	})
	return pauseDur, err
}

// SeedVolume belongs to warm volumes, which this driver does not have.
func (d *Driver) SeedVolume(context.Context, string, string, string) error {
	return unsupported("has no warm volumes to seed")
}

// ImageIsSnapshot reports whether ref is one of this driver's snapshot
// references.
func (d *Driver) ImageIsSnapshot(_ context.Context, imageRef string) (bool, error) {
	return d.volumes.OwnsRef(imageRef), nil
}

// RemoveImage deletes a snapshot reference. Unlike an image store it
// never refuses because a run was booted from the snapshot: the reference
// is gone at once and its storage follows when the last clone does.
func (d *Driver) RemoveImage(ctx context.Context, imageRef string) error {
	if !d.volumes.OwnsRef(imageRef) {
		return fmt.Errorf("%w: not a vm snapshot ref: %s", run.ErrBadRequest, imageRef)
	}
	return d.volumes.RemoveSnapshot(ctx, imageRef)
}

// Sweep is the startup cleanup: every VM process and every run volume
// this daemon identity owns is a leftover of a previous daemon life —
// running runs do not survive a restart, and stopped ones have neither.
// The warm pool's VMs are among them: they are VMs of this identity like
// any other, with run volumes, cgroups and runtime dirs of the same kind,
// so the same sweep finds and removes them. Processes go first; a volume
// cannot be destroyed while one has it open, and a run's network
// namespace is only removed once the VM behind its tap is dead.
//
// Once it has succeeded, the warm pool (if one is configured) starts
// filling: never before, or the sweep would take its VMs for leftovers.
func (d *Driver) Sweep(ctx context.Context) (processes, volumes int, err error) {
	// A driver of the same identity in this process (a test's daemon that
	// "crashed") stops filling its pool first: it could otherwise boot a
	// VM behind the sweep's back.
	standDownWarmPools(d.owner, d)
	if processes, err = d.hypervisor.Sweep(ctx); err != nil {
		return processes, 0, fmt.Errorf("sweep vm processes: %w", err)
	}
	if d.network != nil {
		taps, err := d.network.Sweep(ctx)
		if err != nil {
			return processes, 0, fmt.Errorf("sweep vm network devices: %w", err)
		}
		if taps > 0 {
			d.log.Info("removed leftover vm network devices", "count", taps)
		}
	}
	if volumes, err = d.volumes.Sweep(ctx); err != nil {
		return processes, volumes, fmt.Errorf("sweep vm volumes: %w", err)
	}
	d.startWarmPool()
	return processes, volumes, nil
}

// ProxyListener is the listener of the proxy of the run with the given
// ID: a socket in the network namespace the run's VM will be in, on the
// gateway address. It is how egress.Pool listens under this driver (its
// Listen field). Only that run's guest can connect to it; closing it
// before a VM was created gives its place in the network back.
func (d *Driver) ProxyListener(runID string) (net.Listener, error) {
	if d.network == nil {
		return nil, unsupported("has no guest networking on this daemon")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	listener, err := d.network.Listen(ctx, run.ContainerName(runID))
	if err != nil {
		return nil, err
	}
	d.log.Info("vm proxy listener ready", "name", run.ContainerName(runID), "addr", listener.Addr().String(), "hostSetup", time.Since(start).String())
	return listener, nil
}

// Gateway is the address a guest reaches its run's proxy at, in every
// run's own network namespace. False when the driver has no networking.
func (d *Driver) Gateway() (string, bool) {
	if d.network == nil {
		return "", false
	}
	return d.network.Gateway().String(), true
}

// Close removes the warm pool's VMs, stops the driver's upkeep of the
// host's network and removes its firewall table when no VM is left. It
// does not touch the VMs runs have.
func (d *Driver) Close(ctx context.Context) error {
	var err error
	d.EvictAllPaused(ctx)
	d.mu.Lock()
	pool := d.pool
	d.mu.Unlock()
	if pool != nil {
		err = pool.close(ctx)
	}
	if d.network == nil {
		return err
	}
	return errors.Join(err, d.network.Close(ctx))
}

// Disk reports the ZFS pool the driver's volumes and snapshots are in:
// the pool's own used and available bytes, of which run volumes are a
// part (GET /v1/capacity's `disk`).
func (d *Driver) Disk(ctx context.Context) (*run.DiskUsage, error) {
	pool, _, _ := strings.Cut(d.volumes.root, "/")
	available, used, err := d.volumes.zfs.Space(ctx, pool)
	if err != nil {
		return nil, err
	}
	return &run.DiskUsage{Kind: "zfs-pool", Name: pool, UsedBytes: used, FreeBytes: available}, nil
}
