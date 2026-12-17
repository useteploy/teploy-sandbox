package run

import (
	"context"
	"errors"
	"io"
	"time"
)

// Off-host durability. With an OffHost configured, a stopped run's
// snapshot is also kept in object storage, beside a small record of the
// run, so that the host that ran it is disposable: any other daemon
// sharing the storage can resume the run. The driver supplies the
// snapshot as a stream (see internal/offhost); the manager decides when
// to publish, who may resume, and when the local copy may go.
//
// A run's record is a series of numbered generations, each created once
// and never changed. This daemon knows a run's generation (remoteGen) and
// only ever moves a run on from the generation it knows: a daemon acting
// on an old view fails instead of overwriting a newer state.

// What a run's `remote` says about its stop.
const (
	// RemotePending: stopped here and not yet off the host. The local
	// snapshot is the only copy.
	RemotePending = "pending"
	// RemoteDurable: the snapshot and the run's record are in remote
	// storage. Only now may the local copy be dropped.
	RemoteDurable = "durable"
	// RemoteFailed: the last attempt to publish failed; it is retried.
	// The local snapshot is the only copy.
	RemoteFailed = "failed"
	// RemoteSuperseded: another daemon took the run over. This copy is
	// kept and can be forked or deleted, never resumed or published.
	RemoteSuperseded = "superseded"
)

// The states of a run's remote record.
const (
	RecordStopped   = "stopped"
	RecordRunning   = "running"
	RecordForked    = "forked"
	RecordDestroyed = "destroyed"
)

// Purposes of an uploaded snapshot.
const (
	PurposeStop     = "stop"
	PurposeSnapshot = "snapshot"
	PurposeMemory   = "memory"
)

// RemoteState is the off-host side of a run (stopped runs, superseded runs,
// and running runs with a completed periodic checkpoint).
type RemoteState struct {
	State string `json:"state,omitempty"`
	// Generation is the generation of the run's remote record this
	// daemon last wrote or read.
	Generation uint64 `json:"generation,omitempty"`
	// Snapshot is the name the stop's snapshot has in remote storage,
	// the same on every daemon.
	Snapshot string `json:"snapshot,omitempty"`
	// MemorySnapshot is the ID of the off-host memory image paired with
	// Snapshot, when one was uploaded (R1, additive).
	MemorySnapshot string `json:"memorySnapshot,omitempty"`
	// Local is whether this host has a copy of the snapshot. A resume
	// without one restores it from remote storage first.
	Local bool `json:"local"`
	// StoredBytes is what the last upload added to remote storage,
	// UploadMs how long it took, and Incremental whether it was sent
	// against the run's previous upload.
	StoredBytes int64      `json:"storedBytes,omitempty"`
	UploadMs    int64      `json:"uploadMs,omitempty"`
	Incremental bool       `json:"incremental,omitempty"`
	DurableAt   *time.Time `json:"durableAt,omitempty"`
	// LastCheckpoint describes the most recent periodic disk checkpoint
	// (omitted unless periodic checkpoints ran for this run).
	LastCheckpoint *CheckpointInfo `json:"lastCheckpoint,omitempty"`
	// Error is why the last publish failed.
	Error string `json:"error,omitempty"`
	// Damage is the chunk a read found not to be the chunk that was
	// uploaded, when that is why the run is not durable. It is kept in
	// the registry so that a restart does not forget it: remote storage
	// would otherwise find the snapshot whole by sizes and call the run
	// durable again (and eviction could then drop the only whole copy).
	Damage *RemoteDamage `json:"damage,omitempty"`
	// Key custody fields (additive; omitted when --remote-kms is unset).
	Tenant string `json:"tenant,omitempty"`
	KID    string `json:"kid,omitempty"`
	Legacy bool   `json:"legacy,omitempty"`
}

// RemoteDamage names one damaged chunk: the snapshot, the upload attempt
// whose chunk it is, and its index.
type RemoteDamage struct {
	Snapshot string `json:"snapshot"`
	Attempt  string `json:"attempt"`
	Chunk    int    `json:"chunk"`
}

// DamageError is an error that says a snapshot is not whole because a
// chunk was read and found damaged, and which one.
type DamageError struct {
	Damage RemoteDamage
	Err    error
}

func (e *DamageError) Error() string { return e.Err.Error() }
func (e *DamageError) Unwrap() error { return e.Err }

// damageOf is the damaged chunk an error names, nil when it names none.
func damageOf(err error) *RemoteDamage {
	var damaged *DamageError
	if errors.As(err, &damaged) {
		d := damaged.Damage
		return &d
	}
	return nil
}

var (
	// ErrRemoteConflict: the run changed on another daemon first, or
	// belongs to one.
	ErrRemoteConflict = errors.New("run is held by another daemon")
	// ErrRemoteUnavailable: remote storage could not be asked, so the
	// daemon cannot tell whether the run is its to change.
	ErrRemoteUnavailable = errors.New("remote storage unavailable")
	// ErrRemoteIncomplete: remote storage was asked, and a snapshot it
	// is supposed to hold is not whole there (its manifest, a chunk, or
	// something its stream builds on is missing). Not a failure to ask:
	// a verdict.
	ErrRemoteIncomplete = errors.New("snapshot is not whole in remote storage")
	// ErrNotCallerSnapshot: the snapshot is a run's stop, which goes
	// with its run and is not a caller's to delete or boot by ID.
	ErrNotCallerSnapshot = errors.New("snapshot belongs to a run")
	// ErrRemoteListing: remote storage's listing did not show what was
	// just written (a chunk that a request by name finds). Not a verdict
	// on the snapshot, and not storage being unreachable either: a
	// service whose listings are behind its writes, which every upload
	// will meet again.
	ErrRemoteListing = errors.New("remote storage's listing does not show what was written")
	// ErrRemoteNeedKey: key custody, pushed mode. A run's record is under
	// a hold key this host was not given, so its payload cannot be read
	// here. Not storage failing, and not a verdict on the run: the record
	// is there and its public section says what it says (LatestPublic);
	// only what needs the payload waits for Cloud to push the key.
	ErrRemoteNeedKey = errors.New("the key this record is under was not pushed to this host")
)

// RemoteRecord is one generation of a run's remote record.
type RemoteRecord struct {
	Run        string
	Generation uint64
	State      string
	// Mine is whether this daemon wrote it.
	Mine  bool
	Owner string
	// Snapshot is the local reference of the snapshot the record names,
	// and SnapshotID its name in remote storage (set on a record read).
	Snapshot   string
	SnapshotID string
	// MemorySnapshot is the ID of the off-host memory image paired with
	// Snapshot ("" when none).
	MemorySnapshot string
	// Payload is the run as the registry file holds a stopped run.
	Payload []byte
	// Key is the run's wrapped data key ("" to have one minted).
	Key       string
	WrittenAt time.Time
	// Tenant and KID are key custody's: the tenant the record's run
	// belongs to, and the hold key its sealed section is under. Both are
	// public (in the record's public section, under the fleet key), and
	// both are "" on a v1 record. Key is then the hold key, wrapped.
	Tenant string
	KID    string
}

// UploadRequest asks for a snapshot to be made durable.
type UploadRequest struct {
	Run string
	Ref string
	// Base is the reference of the run's previous upload, when this host
	// still has it: the stream is then only what changed since.
	Base string
	// Key is the run's wrapped data key, "" for a run without one yet.
	Key     string
	Purpose string
	// Tenant is key custody's: the tenant the run belongs to. "" is the
	// default tenant. Ignored without a key source.
	Tenant string
	// Bases are the stream hashes of the base images the run may descend
	// from, by base image ID: what Cloud blessed. When not nil, a base
	// image that is not among them is refused, and one that is must hash
	// to its blessed stream, in the bucket and on this host; a stream
	// sent against it is pinned to the blessed hash. In pushed mode this
	// is always required (nil is read as none blessed). Ignored without
	// a key source.
	Bases map[string]string
}

// UploadResult describes an upload.
type UploadResult struct {
	// ID is the snapshot's name in remote storage, the same on every host.
	ID  string
	Key string
	// StoredBytes is the size of what was written; StreamBytes of the
	// stream before encryption. Both are zero when Already.
	StoredBytes int64
	StreamBytes int64
	Incremental bool
	// Already: the snapshot was in remote storage; nothing was sent.
	Already bool
	Took    time.Duration
	// Key custody pin of the uploaded manifest (populated in custody mode so
	// running-record checkpoints pin the exact manifest written without a
	// second bucket read).
	KID          string
	StreamSHA256 string
}

// RotateStats is what one master-key rotation pass did. Nothing was
// re-uploaded: the data keys themselves did not change, only the master
// each is wrapped by — which is also why a rotation is not a recovery
// from a master key that leaked. PreviousKeyNeeded says whether the pass
// saw anything a previous master still opens, and PreviousKeyNeededFor
// why, in words; a pass that ends without it is necessary for retiring
// the previous master, and every daemon's own pass must end so.
type RotateStats struct {
	Manifests         int `json:"manifestsRewrapped"`
	ManifestsCurrent  int `json:"manifestsCurrent"`
	ManifestsSkipped  int `json:"manifestsSkipped"`
	Records           int `json:"recordsRewrapped"`
	RecordsCurrent    int `json:"recordsCurrent"`
	RecordsRunning    int `json:"recordsRunning"`
	RecordsConflicted int `json:"recordsConflicted"`
	RecordsUnfenced   int `json:"recordsUnfenced"`
	RecordsDestroyed  int `json:"recordsDestroyed"`
	// RecordsRunningPrevious and RecordsDestroyedPrevious are the
	// running and destroyed records a previous master still wraps.
	RecordsRunningPrevious   int `json:"recordsRunningPrevious"`
	RecordsDestroyedPrevious int `json:"recordsDestroyedPrevious"`
	// RecordsNeedKey is key custody's: stopped runs' records under a
	// previous fleet key whose hold key this host was not given, so that
	// their next generation could not be written. Left as they are, and
	// counted under previousKeyNeeded: a host that holds those keys runs
	// the pass again.
	RecordsNeedKey int `json:"recordsNeedKey,omitempty"`
	// LocalKeys is how many data keys in this daemon's own registry
	// (running runs, snapshot uploads owed) were re-wrapped by the pass;
	// LocalKeysFailed how many could not be.
	LocalKeys       int `json:"localKeysRewrapped"`
	LocalKeysFailed int `json:"localKeysFailed"`
	// OldKeysRemaining is key custody's: objects still wrapping a hold key
	// under a previous tenant key version (local key-file rotation).
	OldKeysRemaining int `json:"oldKeysRemaining,omitempty"`
	// PreviousKeyNeeded: the previous master key must stay configured.
	PreviousKeyNeeded    bool     `json:"previousKeyNeeded"`
	PreviousKeyNeededFor []string `json:"previousKeyNeededFor"`
}

// OffHost is remote storage as the manager uses it.
type OffHost interface {
	// Fenced is whether storage can decide between two daemons (it has
	// conditional writes).
	Fenced() bool
	// Upload makes a snapshot durable. Uploading one that is already
	// there is cheap and succeeds.
	Upload(ctx context.Context, req UploadRequest) (UploadResult, error)
	// Advance creates record.Generation, which must be the generation
	// after the run's newest. ErrRemoteConflict when it is not, or when
	// another daemon created it first. It returns the run's key.
	Advance(ctx context.Context, record RemoteRecord) (key string, err error)
	// Latest is a run's newest generation; ErrNotFound for none.
	Latest(ctx context.Context, run string) (RemoteRecord, error)
	// LatestPublic is Latest of a record's public section alone: state,
	// generation, owner, snapshot, tenant and key ID, which are under
	// the fleet key, and no payload. With key custody it is what the
	// sync counts and fences by, since it never needs a hold key this
	// host may lack (where Latest answers ErrRemoteNeedKey). Without key
	// custody it is Latest.
	LatestPublic(ctx context.Context, run string) (RemoteRecord, error)
	// Pushed reports key custody's pushed mode: this host holds only the
	// hold keys Cloud pushed to it. It adopts no run it does not know —
	// it could not open the record's payload, and a run arrives when
	// Cloud resumes it here.
	Pushed() bool
	// Runs is every run with a record, and its newest generation.
	Runs(ctx context.Context) (map[string]uint64, error)
	// Ensure makes sure this host has the snapshot, restoring it from
	// remote storage when it does not. ErrNotFound when it is in
	// neither place.
	Ensure(ctx context.Context, ref string) error
	// Verify checks that the snapshot is whole in remote storage, with
	// everything its stream builds on: ErrRemoteIncomplete when it is
	// not, another error when storage could not be asked. Upload has
	// done this for what it reports; a caller verifies again whenever
	// time has passed and something depends on the answer — before the
	// only other copy is deleted, and on the scrub's schedule.
	Verify(ctx context.Context, ref string) error
	// SnapshotPurpose is what remote storage says a snapshot is
	// (PurposeStop or PurposeSnapshot) and which run it was taken of;
	// found is false when remote storage has no such snapshot.
	SnapshotPurpose(ctx context.Context, ref string) (purpose, owner string, found bool, err error)
	// Rewrap returns a wrapped data key under the current master key.
	Rewrap(owner, key string) (string, error)
	HasLocal(ctx context.Context, ref string) (bool, error)
	HasRemote(ctx context.Context, ref string) (bool, error)
	// Ref is the local reference of a snapshot ID; false for a string
	// that is not an ID.
	Ref(id string) (string, bool)
	// DeleteSnapshot removes a caller's snapshot from remote storage.
	// One that is not there is not an error; a run's stop snapshot is
	// ErrNotCallerSnapshot.
	DeleteSnapshot(ctx context.Context, ref string) error
	// Collect deletes what nothing refers to any more.
	Collect(ctx context.Context) error
	// Rotate re-wraps the bucket's keys under the current master: every
	// manifest, and every stopped run's record as a new generation with
	// the state and the owner unchanged. Chunks do not move.
	Rotate(ctx context.Context) (RotateStats, error)
	// RemoteID is the universal ID of a snapshot ref, the name it has
	// on every daemon sharing the storage; false for a ref that is not
	// one of this daemon's snapshot refs.
	RemoteID(ref string) (string, bool)
	// ListSnapshots lists the caller snapshots in the bucket: what a
	// create with image "snapshot:<id>" can boot, and what a delete by
	// that ID can remove.
	ListSnapshots(ctx context.Context) ([]RemoteSnapshot, error)
	// Pressure is whether local storage is short enough that copies
	// which are safe in remote storage should go.
	Pressure(ctx context.Context) (bool, error)
	// ScrubContent reads up to budget bytes of the chunks of the given
	// snapshots and of everything they build on, going on from where
	// the last call stopped, and holds each chunk to the SHA-256 its
	// manifest records. Damaged lists the refs whose chain holds a chunk
	// a read has found damaged (now or before): Verify reports those not
	// whole from then on.
	ScrubContent(ctx context.Context, refs []string, budget int64) (ContentScrub, error)
	// RememberDamage tells remote storage again what a read found before
	// this daemon restarted (RemoteState.Damage), until a read finds the
	// chunk whole or the snapshot is uploaded again.
	RememberDamage(damage RemoteDamage)
	// RecheckDamage reads a remembered damaged chunk again: whole is
	// true when it now reads as uploaded, or the snapshot has been
	// uploaded again since (its manifest names another attempt).
	RecheckDamage(ctx context.Context, damage RemoteDamage) (whole bool, err error)
}

// ContentScrub is what one round of the scrub that reads found.
type ContentScrub struct {
	// ReadBytes is what was fetched; Snapshots how many snapshots were
	// read through in this round; Complete whether every snapshot asked
	// about has now been read through since the pass began (the next
	// round begins a new pass).
	ReadBytes int64
	Snapshots int
	Complete  bool
	Damaged   []string
}

// RemoteSnapshot is one caller snapshot in the bucket. Membership is
// the durability probe: a snapshot the upload of which failed is here
// exactly when its retry has landed.
type RemoteSnapshot struct {
	ID string `json:"id"`
	// Run is the run the snapshot was taken of, if it said so.
	Run string `json:"run,omitempty"`
	// CreatedAt is when the snapshot was uploaded (a rotation re-wraps
	// the manifest but keeps this).
	CreatedAt time.Time `json:"createdAt"`
	// StoredBytes is what the snapshot occupies in the bucket.
	StoredBytes int64 `json:"storedBytes"`
	// Tenant is the tenant of the run the snapshot was taken of (key
	// custody); absent on a snapshot uploaded without it.
	Tenant string `json:"tenant,omitempty"`
}

// UploadMemoryRequest uploads a sealed VM memory image stream paired with a
// run's disk snapshot (R1).
type UploadMemoryRequest struct {
	// ID is the memory snapshot ID (lower-case ULID; never a base- ID).
	ID       string
	Run      string
	DiskRef  string
	DiskID   string
	DiskGUID string
	Key      string
	Tenant   string
}

// UploadMemoryResult describes a completed off-host memory image upload.
type UploadMemoryResult struct {
	ID           string
	Key          string
	StoredBytes  int64
	StreamBytes  int64
	KID          string
	StreamSHA256 string
	Took         time.Duration
}

// DownloadMemoryRequest fetches and authenticates an off-host memory image
// paired with a run's disk snapshot (R1).
type DownloadMemoryRequest struct {
	ID                 string
	Run                string
	DiskRef            string
	DiskID             string
	Tenant             string
	ExpectKID          string
	ExpectStreamSHA256 string
}

// OffHostMemory is an optional extension of OffHost implemented by
// *offhost.Service for uploading, verifying, and downloading PurposeMemory
// snapshot streams (R1).
type OffHostMemory interface {
	UploadMemory(ctx context.Context, req UploadMemoryRequest, stream io.Reader) (UploadMemoryResult, error)
	DownloadMemory(ctx context.Context, req DownloadMemoryRequest, dst io.Writer) error
	VerifyMemory(ctx context.Context, id string) error
}
