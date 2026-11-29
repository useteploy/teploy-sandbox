package run

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Periodic disk checkpoints of running runs (W4 / C1, design §4.1).
//
// While a run is running and checkpointing is enabled (--checkpoint-interval),
// the daemon periodically takes a crash-consistent disk snapshot (agent sync,
// vm.pause, ZFS snapshot, vm.resume) without stopping the VM and without
// requiring the run to be idle: checkpoints serialize with Stop, Fork,
// caller Snapshot and Destroy via the per-run capture flag (capturing) rather
// than exclusive/execs, and serialize remote record advances via
// checkpointAdvancing so Destroy/Stop/key-rotation/access writes never race
// generation numbers.
//
// An unchanged disk (written == 0 since the last durable checkpoint) skips
// both the pause and the upload; when a previous upload failed and the disk is
// still unchanged, the existing local checkpoint is retried without pausing
// the VM again. Locally the run keeps at most its last two checkpoint
// snapshots; with off-host storage each checkpoint is uploaded incrementally
// against the previous durable upload and advances the run's remote record one
// generation (state "running", snapshot <checkpoint>, sealed pin updated) so a
// takeover after host loss restores the newest durable checkpoint or stop.
//
// A checkpoint's record is written only for the VM the checkpoint was
// taken of, still running. The run's name is not enough to tell that (a
// VM driver may reuse it after a stop and a resume, and a record from
// before the stop would then stand over the stop's own), and neither is
// the run's container generation alone (a Run built from a record, for a
// run that left this host and came back, starts again at zero): every
// such guard is sameVM, on the Run's instance and its generation.

const (
	// MinCheckpointSec is the shortest per-run checkpoint cadence allowed.
	MinCheckpointSec = 60
	// MinCheckpointInterval is MinCheckpointSec as a duration.
	MinCheckpointInterval = MinCheckpointSec * time.Second
	// maxLocalCheckpoints is how many local checkpoint snapshots a running run
	// keeps on disk before releasing older ones.
	maxLocalCheckpoints = 2
	// checkpointParallel bounds concurrent periodic checkpoints across runs.
	checkpointParallel = 4
	// checkpointAdvanceTimeout bounds the short S3 record PUT while
	// checkpointAdvancing is held so Stop/Fork/Destroy/Snapshot never wait on
	// an unbounded publish timeout.
	checkpointAdvanceTimeout = 30 * time.Second
)

// DiskCheckpointer is an optional interface implemented by a driver (the VM
// driver) that supports periodic disk checkpoints: reporting bytes written to
// a run's disk since a prior snapshot (to skip unchanged disks without pausing)
// and taking a disk snapshot while measuring the hypervisor pause duration.
type DiskCheckpointer interface {
	DiskWrittenSince(ctx context.Context, containerID, snapshotRef string) (int64, error)
	CheckpointSnapshot(ctx context.Context, containerID, imageRef string) (pause time.Duration, err error)
}

// CheckpointRequest is the POST /v1/runs/{id}/checkpoint body (R1, §4.2).
type CheckpointRequest struct {
	// Memory requests a paired memory+disk checkpoint of a running VM
	// (requires --vm-memory-snapshots, rate-limited by --vm-memory-checkpoint-min).
	Memory bool `json:"memory,omitempty"`
}

// CheckpointInfo describes the most recent completed disk or memory checkpoint
// of a run, reported in remote.lastCheckpoint and POST /v1/runs/{id}/checkpoint.
type CheckpointInfo struct {
	At                time.Time `json:"at"`
	Snapshot          string    `json:"snapshot"`
	PauseMs           int64     `json:"pauseMs"`
	StoredBytes       int64     `json:"storedBytes,omitempty"`
	Incremental       bool      `json:"incremental,omitempty"`
	Memory            bool      `json:"memory,omitempty"`
	MemoryImage       string    `json:"memoryImage,omitempty"`
	MemoryStoredBytes int64     `json:"memoryStoredBytes,omitempty"`
}

func cloneCheckpointInfo(in *CheckpointInfo) *CheckpointInfo {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

// localSnapshotID extracts a short snapshot identifier from a local driver ref
// (e.g. "pool/teploy-snap-<ulid>@<ulid>" -> "<ulid>", or "repo:<id>" -> "<id>")
// so local-only lastCheckpoint.snapshot never exposes raw host ZFS paths.
func localSnapshotID(ref string) string {
	if _, after, ok := strings.Cut(ref, "@"); ok && after != "" {
		return after
	}
	if _, after, ok := strings.Cut(ref, ":"); ok && after != "" {
		return after
	}
	return ref
}

// resolveCheckpointInterval validates a caller-supplied checkpointSec against
// the daemon's configured --checkpoint-interval (0 = disabled). When reqSec is
// 0, inherit is used (capped to m.CheckpointInterval if enabled, 0 if disabled).
func (m *Manager) resolveCheckpointInterval(reqSec int, inherit time.Duration) (time.Duration, error) {
	if reqSec < 0 {
		return 0, fmt.Errorf("%w: checkpointSec must not be negative", ErrBadRequest)
	}
	if reqSec > 0 {
		if m.CheckpointInterval <= 0 {
			return 0, fmt.Errorf("%w: periodic checkpoints are not enabled on this daemon (--checkpoint-interval)", ErrBadRequest)
		}
		if reqSec < MinCheckpointSec {
			return 0, fmt.Errorf("%w: checkpointSec must be at least %d", ErrBadRequest, MinCheckpointSec)
		}
		d := time.Duration(reqSec) * time.Second
		if d > m.CheckpointInterval {
			return 0, fmt.Errorf("%w: checkpointSec %d exceeds the daemon's --checkpoint-interval (%s)", ErrBadRequest, reqSec, m.CheckpointInterval)
		}
		return d, nil
	}
	if m.CheckpointInterval <= 0 {
		return 0, nil
	}
	if inherit > 0 {
		if inherit > m.CheckpointInterval {
			return m.CheckpointInterval, nil
		}
		if inherit < MinCheckpointInterval {
			return MinCheckpointInterval, nil
		}
		return inherit, nil
	}
	return m.CheckpointInterval, nil
}

// sameVM says whether live is the VM current was a copy of, still: the same
// Run (its instance), running, in the same container generation of it. Work
// started for a VM and finished after a stop and a resume, or after the run
// left this host and came back as another Run, is not to land on what runs
// now: a record written then stands over the stop's own.
func sameVM(live, current *Run) bool {
	return live.instance == current.instance &&
		live.usageGen == current.usageGen &&
		live.State == StateRunning && live.ContainerID == current.ContainerID
}

// waitCapture waits for any in-flight short local checkpoint capture on id to
// finish before Stop, Fork, caller Snapshot, or Destroy checks exclusivity.
func (m *Manager) waitCapture(ctx context.Context, id string) error {
	for {
		m.mu.Lock()
		current, ok := m.runs[id]
		var wait chan struct{}
		if ok && current.capturing {
			wait = current.captureDone
		}
		m.mu.Unlock()
		if wait == nil {
			return nil
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// waitCheckpointAdvance waits for any in-flight checkpoint remote record
// Advance on id to finish before Destroy, Stop, Fork, key rotation, or access
// writes inspect live.remoteGen and write the next generation.
func (m *Manager) waitCheckpointAdvance(ctx context.Context, id string) error {
	for {
		m.mu.Lock()
		current, ok := m.runs[id]
		var wait chan struct{}
		if ok && current.checkpointAdvancing {
			wait = current.checkpointAdvanceDone
		}
		m.mu.Unlock()
		if wait == nil {
			return nil
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// beginCheckpointCapture acquires the per-run capture serialization for a
// periodic checkpoint WITHOUT requiring the run to be idle (execs > 0 is
// allowed) and WITHOUT setting exclusive (execs/writes/leases continue
// uninterrupted). Returns ok=false if the run is not currently eligible.
func (m *Manager) beginCheckpointCapture(id string) (snapshot *Run, endCapture func(), endUpload func(), ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, exists := m.runs[id]
	if !exists || current.State != StateRunning || current.ContainerID == "" ||
		current.pendingCleanup || current.exclusive || current.removing ||
		current.capturing || m.uploadingLocked(id) || current.checkpointAdvancing {
		return nil, nil, nil, false
	}
	if current.Remote != nil && current.Remote.State == RemoteSuperseded {
		return nil, nil, nil, false
	}
	done := make(chan struct{})
	current.capturing = true
	current.captureDone = done
	m.beginUploadLocked(id)
	copied := *current
	copied.checkpoints = slices.Clone(current.checkpoints)

	var capOnce sync.Once
	endCapture = func() {
		capOnce.Do(func() {
			m.mu.Lock()
			if live, exists := m.runs[id]; exists && live.captureDone == done {
				live.capturing = false
				live.captureDone = nil
			}
			m.mu.Unlock()
			close(done)
		})
	}
	var upOnce sync.Once
	endUpload = func() {
		upOnce.Do(func() {
			m.mu.Lock()
			m.endUploadLocked(id)
			m.mu.Unlock()
		})
	}
	return &copied, endCapture, endUpload, true
}

// pinLocked increments pin counts for refs while the caller already holds
// Manager.mu, and returns an unpin function safe to call outside Manager.mu.
func (m *Manager) pinLocked(refs ...string) func() {
	pinned := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref != "" {
			m.pins[ref]++
			pinned = append(pinned, ref)
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			var due []string
			m.mu.Lock()
			for _, ref := range pinned {
				if m.pins[ref]--; m.pins[ref] <= 0 {
					delete(m.pins, ref)
					if m.releaseOwed[ref] {
						delete(m.releaseOwed, ref)
						due = append(due, ref)
					}
				}
			}
			m.mu.Unlock()
			m.releaseImages(due)
		})
	}
}

// checkpointViewLocked projects a run's latest checkpoint metadata into its
// API view without mutating live.Remote (so running runs keep live.Remote ==
// nil internally unless superseded). Caller holds Manager.mu.
func (m *Manager) checkpointViewLocked(live *Run, view *Run) {
	if live.lastCheckpoint == nil {
		return
	}
	cp := cloneCheckpointInfo(live.lastCheckpoint)
	if view.Remote != nil {
		state := *view.Remote
		state.LastCheckpoint = cp
		view.Remote = &state
		return
	}
	state := RemoteState{
		Generation:     live.remoteGen,
		Local:          true,
		LastCheckpoint: cp,
	}
	if m.OffHost != nil && live.remoteGen > 0 {
		state.State = RemoteDurable
	}
	view.Remote = &state
}

// CheckpointRun takes one periodic disk checkpoint of running run id (skipping
// if the driver reports zero bytes written since the previous durable
// checkpoint/base; if a prior off-host upload failed and the disk is still
// unchanged, retries uploading the newest local checkpoint without pausing the
// VM again). Returns (info, taken, err).
func (m *Manager) CheckpointRun(ctx context.Context, id string) (*CheckpointInfo, bool, error) {
	return m.checkpointDiskRun(ctx, id, false)
}

func (m *Manager) checkpointDiskRun(ctx context.Context, id string, forceCapture bool) (*CheckpointInfo, bool, error) {
	current, endCapture, endUpload, ok := m.beginCheckpointCapture(id)
	if !ok {
		if forceCapture {
			m.mu.Lock()
			live, exists := m.runs[id]
			if !exists {
				m.mu.Unlock()
				return nil, false, ErrNotFound
			}
			state := live.State
			superseded := live.Remote != nil && live.Remote.State == RemoteSuperseded
			m.mu.Unlock()
			if state == StateStopped {
				return nil, false, stoppedErr(id)
			}
			if superseded {
				return nil, false, fmt.Errorf("%w: run %s was taken over by another daemon", ErrRemoteConflict, id)
			}
			return nil, false, ErrBusy
		}
		return nil, false, nil
	}
	defer endCapture()
	defer endUpload()

	scheduleNext := func() {
		m.mu.Lock()
		if live, exists := m.runs[id]; exists && live.instance == current.instance && live.checkpointInterval > 0 {
			live.nextCheckpointAt = m.now().Add(live.checkpointInterval)
		}
		m.mu.Unlock()
	}

	newestLocal := ""
	if n := len(current.checkpoints); n > 0 {
		newestLocal = current.checkpoints[n-1]
	}
	dirtyRef := newestLocal
	if dirtyRef == "" {
		dirtyRef = current.base
	}

	dc, hasDC := m.runtime.(DiskCheckpointer)
	reuseLocal := false
	if hasDC && !forceCapture {
		written, err := dc.DiskWrittenSince(ctx, current.ContainerID, dirtyRef)
		if err != nil {
			m.log.Warn("checkpoint dirty check failed; proceeding with checkpoint", "id", id, "error", err)
		} else if written == 0 {
			// If off-host is enabled and the newest local checkpoint has NOT
			// been made durable yet (newestLocal != current.base), retry
			// uploading it without pausing the VM again (S1).
			if m.OffHost != nil && newestLocal != "" && newestLocal != current.base {
				reuseLocal = true
			} else {
				scheduleNext()
				m.log.Debug("periodic checkpoint skipped: disk unchanged", "id", id, "since", dirtyRef)
				return nil, false, nil
			}
		}
	}

	var (
		ref        string
		capturedAt time.Time
		pauseMs    int64
		err        error
	)
	if reuseLocal {
		ref = newestLocal
		capturedAt = current.lastCapturedAt
		pauseMs = current.lastCapturedPauseMs
		if capturedAt.IsZero() {
			capturedAt = m.now()
		}
	} else {
		// Phase 1: short local disk snapshot while holding capturing (no
		// exclusive, execs keep running).
		ref = m.newSnapshotRef()
		var pause time.Duration
		if hasDC {
			pause, err = dc.CheckpointSnapshot(ctx, current.ContainerID, ref)
		} else {
			began := time.Now()
			err = m.runtime.Snapshot(ctx, current.ContainerID, current.CachePath, ref)
			pause = time.Since(began)
		}
		if err != nil {
			endCapture()
			scheduleNext()
			m.log.Warn("periodic checkpoint capture failed", "id", id, "error", err)
			return nil, false, err
		}
		capturedAt = m.now()
		pauseMs = pause.Milliseconds()
	}

	// Under Manager.mu: record the new local checkpoint, trim to last 2, AND
	// pin (ref, base) atomically BEFORE calling endCapture() so a concurrent
	// Stop/Destroy cannot delete ref in between (S6).
	var (
		evictLocal []string
		base       string
		key        string
		origKID    string
		tenant     string
		bases      map[string]string
		superseded bool
		unpin      func()
	)
	m.mu.Lock()
	live, exists := m.runs[id]
	if !exists || !sameVM(live, current) {
		m.mu.Unlock()
		endCapture()
		if !reuseLocal {
			m.releaseImages([]string{ref})
		}
		return nil, false, nil
	}
	if !reuseLocal {
		live.checkpoints = append(live.checkpoints, ref)
		live.lastCapturedAt = capturedAt
		live.lastCapturedPauseMs = pauseMs
		for len(live.checkpoints) > maxLocalCheckpoints {
			oldest := live.checkpoints[0]
			live.checkpoints = live.checkpoints[1:]
			if oldest != live.base {
				evictLocal = append(evictLocal, oldest)
			}
		}
	}
	base = live.base
	key = live.remoteKey
	origKID = live.remoteKID
	tenant = live.tenant
	bases = cloneBases(live.remoteBases)
	superseded = live.Remote != nil && live.Remote.State == RemoteSuperseded
	if m.OffHost != nil && !superseded {
		unpin = m.pinLocked(ref, base)
	}
	m.mu.Unlock()
	if unpin != nil {
		defer unpin()
	}

	// Capture phase is complete: unblock any waiting Stop/Fork/Snapshot/Destroy
	// before performing disk cleanup or network upload.
	endCapture()
	if !reuseLocal {
		m.persist()
		m.releaseImages(evictLocal)
	}

	// Local-only mode (no OffHost configured): local checkpoint is done.
	if m.OffHost == nil {
		info := &CheckpointInfo{At: capturedAt, Snapshot: localSnapshotID(ref), PauseMs: pauseMs}
		m.mu.Lock()
		if live, exists := m.runs[id]; exists && sameVM(live, current) {
			live.lastCheckpoint = info
			if live.checkpointInterval > 0 {
				live.nextCheckpointAt = m.now().Add(live.checkpointInterval)
			}
		}
		m.mu.Unlock()
		m.log.Info("periodic disk checkpoint captured", "id", id, "snapshot", info.Snapshot, "pauseMs", pauseMs)
		return cloneCheckpointInfo(info), true, nil
	}

	if superseded {
		scheduleNext()
		return nil, false, nil
	}

	// Phase 2a: stream incremental upload to remote storage (no capture or
	// record lock held; ref and base are pinned).
	uploadCtx, cancel := context.WithTimeout(ctx, m.publishTimeout())
	defer cancel()
	uploaded, err := m.upload(uploadCtx, UploadRequest{
		Run:     id,
		Ref:     ref,
		Base:    base,
		Key:     key,
		Purpose: PurposeStop,
		Tenant:  tenant,
		Bases:   bases,
	})
	if err != nil {
		scheduleNext()
		m.log.Warn("periodic checkpoint upload failed; local copy kept for retry", "id", id, "snapshot", ref, "error", err)
		return nil, false, err
	}

	// In custody mode, never advance a RecordRunning without an authenticated
	// snapshot pin from the upload (S7).
	if m.custody() != nil && (uploaded.KID == "" || uploaded.StreamSHA256 == "") {
		scheduleNext()
		err := fmt.Errorf("%w: checkpoint upload %s returned no custody pin", ErrRemoteIncomplete, uploaded.ID)
		m.log.Error("periodic checkpoint missing custody pin; not advancing record", "id", id, "snapshot", uploaded.ID)
		return nil, false, err
	}

	// Phase 2b: serialize ONLY the short bounded S3 record Advance + remoteGen
	// commit against Destroy, Stop, Fork, key rotation, and access writes via
	// checkpointAdvancing (B2 + Should-fix 1).
	m.mu.Lock()
	live, exists = m.runs[id]
	if !exists || !sameVM(live, current) ||
		live.removing || live.exclusive || (live.Remote != nil && live.Remote.State == RemoteSuperseded) {
		m.mu.Unlock()
		return nil, false, nil
	}
	// If the run's hold key rotated while the upload ran, do not advance a
	// record pointing at a manifest sealed under the retired key (S2).
	if origKID != "" && live.remoteKID != origKID {
		m.mu.Unlock()
		scheduleNext()
		return nil, false, nil
	}
	advDone := make(chan struct{})
	live.checkpointAdvancing = true
	live.checkpointAdvanceDone = advDone
	var advOnce sync.Once
	endAdvance := func() {
		advOnce.Do(func() {
			m.mu.Lock()
			if live, exists := m.runs[id]; exists && live.checkpointAdvanceDone == advDone {
				live.checkpointAdvancing = false
				live.checkpointAdvanceDone = nil
			}
			m.mu.Unlock()
			close(advDone)
		})
	}

	generation := live.remoteGen
	writeKey := uploaded.Key
	if writeKey == "" {
		writeKey = live.remoteKey
	}
	prevPinKID, prevPinSHA := live.remotePinKID, live.remotePinSHA256
	prevRemoteMem := live.remoteMemory
	setPinKID, setPinSHA := prevPinKID, prevPinSHA
	if uploaded.KID != "" || uploaded.StreamSHA256 != "" {
		live.remotePinKID, live.remotePinSHA256 = uploaded.KID, uploaded.StreamSHA256
		setPinKID, setPinSHA = uploaded.KID, uploaded.StreamSHA256
	}
	// Disk-only checkpoint supersedes any older off-host memory image.
	live.remoteMemory = nil
	payload := m.remotePayloadLocked(live)
	ports := slices.Clone(live.accessPorts)
	writeTenant := live.tenant
	if generation == 0 {
		// Record in memory ahead of the gen-1 write so Destroy always writes a
		// tombstone even if the Advance reply is lost (N1).
		live.firstRecordTried = true
	}
	m.mu.Unlock()
	defer endAdvance()

	advCtx, cancelAdv := context.WithTimeout(ctx, checkpointAdvanceTimeout)
	landedGen, writtenKey, advErr := m.advanceCheckpointRecord(advCtx, id, generation, ref, "", payload, writeKey, writeTenant, origKID)
	cancelAdv()
	if advErr != nil {
		m.restoreCheckpointPin(current, setPinKID, setPinSHA, prevPinKID, prevPinSHA, prevRemoteMem)
		endAdvance()
		scheduleNext()
		if errors.Is(advErr, ErrRemoteConflict) {
			recCtx, cancelRec := context.WithTimeout(context.WithoutCancel(ctx), checkpointAdvanceTimeout)
			_ = m.reconcileRun(recCtx, id, false)
			cancelRec()
		}
		m.log.Warn("periodic checkpoint record advance failed", "id", id, "generation", generation+1, "error", advErr)
		return nil, false, remoteErr(advErr)
	}

	// B1: Record landedGen immediately after Advance succeeds (BEFORE Verify)
	// so a subsequent Verify failure never leaves live.remoteGen behind S3,
	// then release checkpointAdvancing immediately so Stop/Destroy/Fork do not
	// wait on Verify!
	m.mu.Lock()
	if live, exists := m.runs[id]; exists && sameVM(live, current) {
		if landedGen > live.remoteGen {
			live.remoteGen = landedGen
		}
		live.remoteHeld = true
		if writtenKey != "" {
			live.remoteKey = writtenKey
			if kid := kidFromWrapped(writtenKey); kid != "" {
				live.remoteKID = kid
				live.remoteLegacy = false
			}
		}
		recordCarriesPortsLocked(live, ports)
	}
	m.mu.Unlock()
	endAdvance()
	m.persist()

	// Verify the snapshot chain is whole after the record names it (same
	// durability bar as publishHeld). If Verify fails, remoteGen already
	// reflects landedGen, while base and lastCheckpoint stay unchanged so the
	// next tick retries.
	if err := m.OffHost.Verify(uploadCtx, ref); err != nil {
		scheduleNext()
		m.log.Warn("periodic checkpoint failed post-record verification", "id", id, "snapshot", uploaded.ID, "error", err)
		return nil, false, err
	}

	info := &CheckpointInfo{
		At:          capturedAt,
		Snapshot:    uploaded.ID,
		PauseMs:     pauseMs,
		StoredBytes: uploaded.StoredBytes,
		Incremental: uploaded.Incremental,
	}
	var releaseOldBase []string
	m.mu.Lock()
	if live, exists := m.runs[id]; exists && sameVM(live, current) &&
		!live.removing && !live.exclusive {
		if live.base != "" && live.base != ref && !slices.Contains(live.checkpoints, live.base) {
			releaseOldBase = append(releaseOldBase, live.base)
		}
		live.base = ref
		live.lastCheckpoint = info
		if live.checkpointInterval > 0 {
			live.nextCheckpointAt = m.now().Add(live.checkpointInterval)
		}
	}
	m.mu.Unlock()
	m.releaseImages(releaseOldBase)
	m.persist()

	m.log.Info("periodic disk checkpoint durable",
		"id", id, "generation", landedGen, "snapshot", uploaded.ID,
		"pauseMs", pauseMs, "storedBytes", uploaded.StoredBytes, "incremental", uploaded.Incremental)
	return cloneCheckpointInfo(info), true, nil
}

// advanceCheckpointRecord writes RecordRunning at generation+1 for a
// checkpoint, recovering cleanly if a previous write of this daemon's landed
// with a lost answer (B1). In custody mode, the catch-up branch requires
// latest.KID to match origKID so a lost-reply key rotation record is never
// built on.
func (m *Manager) advanceCheckpointRecord(ctx context.Context, id string, generation uint64, ref, memorySnapshot string, payload []byte, key, tenant, origKID string) (landedGen uint64, writtenKey string, err error) {
	for try := 0; try < 2; try++ {
		writtenKey, err = m.OffHost.Advance(ctx, RemoteRecord{
			Run:            id,
			Generation:     generation + 1,
			State:          RecordRunning,
			Snapshot:       ref,
			MemorySnapshot: memorySnapshot,
			Payload:        payload,
			Key:            key,
			Tenant:         tenant,
		})
		if err == nil {
			return generation + 1, writtenKey, nil
		}
		if !errors.Is(err, ErrRemoteConflict) {
			return 0, "", err
		}
		latest, latestErr := m.remoteLatest(ctx, id)
		if latestErr != nil {
			return 0, "", fmt.Errorf("%w: %v", ErrRemoteUnavailable, latestErr)
		}
		kidMatches := origKID == "" || latest.KID == origKID
		switch {
		case latest.Mine && latest.State == RecordRunning && latest.Snapshot == ref && latest.MemorySnapshot == memorySnapshot && latest.Generation > generation && kidMatches:
			// This exact checkpoint record already landed (lost response).
			k := latest.Key
			if k == "" {
				k = key
			}
			return latest.Generation, k, nil
		case latest.Mine && latest.State == RecordRunning && latest.Generation > generation && try == 0 && kidMatches:
			// An earlier checkpoint or access write of this daemon's landed
			// with a lost response; catch up and write the next generation.
			m.log.Warn("checkpoint caught up to this daemon's own newer running record", "id", id, "known", generation, "remote", latest.Generation)
			generation = latest.Generation
			if latest.Key != "" {
				key = latest.Key
			}
		default:
			return 0, "", err
		}
	}
	return 0, "", err
}

// restoreCheckpointPin restores prevPin only if the run is still the same
// running instance and still carries the exact pin this attempt installed (S5).
func (m *Manager) restoreCheckpointPin(current *Run, setKID, setSHA, prevKID, prevSHA string, prevRemoteMem *RemoteMemoryMeta) {
	m.mu.Lock()
	if live, exists := m.runs[current.ID]; exists &&
		sameVM(live, current) &&
		live.remotePinKID == setKID && live.remotePinSHA256 == setSHA {
		live.remotePinKID, live.remotePinSHA256 = prevKID, prevSHA
		live.remoteMemory = prevRemoteMem
	}
	m.mu.Unlock()
}

// CheckpointExplicit implements POST /v1/runs/{id}/checkpoint (R1, §4.2).
// With req.Memory == false it takes an immediate disk-only checkpoint.
// With req.Memory == true it takes a paired disk+memory checkpoint of a running
// VM, rate-limited per run by --vm-memory-checkpoint-min (default 10m), and
// uploads both off-host when remote storage is configured.
func (m *Manager) CheckpointExplicit(ctx context.Context, id string, req CheckpointRequest) (*CheckpointInfo, error) {
	if _, ok := m.runtime.(DiskCheckpointer); !ok {
		return nil, fmt.Errorf("%w: checkpoints require the vm driver", ErrBadRequest)
	}
	if !req.Memory {
		info, _, err := m.checkpointDiskRun(ctx, id, true)
		return info, err
	}
	rmk := m.remoteMemoryKeeper()
	if rmk == nil {
		return nil, fmt.Errorf("%w: memory checkpoints require --vm-memory-snapshots", ErrBadRequest)
	}
	minInterval := m.memoryCheckpointMin()

	// Atomically validate state, enforce rate limit, and reserve the
	// capture and the upload under m.mu so concurrent memory checkpoints
	// cannot bypass the per-run rate limit.
	m.mu.Lock()
	live, ok := m.runs[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	if live.State == StateStopped {
		m.mu.Unlock()
		return nil, stoppedErr(id)
	}
	if live.Remote != nil && live.Remote.State == RemoteSuperseded {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: run %s was taken over by another daemon", ErrRemoteConflict, id)
	}
	if live.pendingCleanup || live.exclusive || live.removing || live.capturing || m.uploadingLocked(id) || live.checkpointAdvancing {
		m.mu.Unlock()
		return nil, ErrBusy
	}
	// A failed attempt paused the guest for nothing: the next is allowed
	// after a tenth of the window, soon enough to retry and not so soon
	// that a caller retrying in a loop pauses the guest again and again.
	window := minInterval
	if live.lastMemoryCheckpointFailed {
		window = max(minInterval/10, time.Second)
	}
	now := m.now()
	if !live.lastMemoryCheckpointAt.IsZero() && now.Sub(live.lastMemoryCheckpointAt) < window {
		wait := window - now.Sub(live.lastMemoryCheckpointAt)
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: memory checkpoints are limited to once per %s per run (try again in %s)", ErrTooManyRequests, minInterval, wait.Round(time.Second))
	}
	done := make(chan struct{})
	live.capturing = true
	live.captureDone = done
	uploading := m.OffHost != nil
	if uploading {
		m.beginUploadLocked(id)
	}
	current := *live
	current.remoteBases = cloneBases(live.remoteBases)
	m.mu.Unlock()

	var capOnce sync.Once
	endCapture := func() {
		capOnce.Do(func() {
			m.mu.Lock()
			if live, exists := m.runs[id]; exists && live.captureDone == done {
				live.capturing = false
				live.captureDone = nil
			}
			m.mu.Unlock()
			close(done)
		})
	}
	var upOnce sync.Once
	endUpload := func() {
		if !uploading {
			return
		}
		upOnce.Do(func() {
			m.mu.Lock()
			m.endUploadLocked(id)
			m.mu.Unlock()
		})
	}
	defer endCapture()
	defer endUpload()
	// The rate limit is charged when the capture is booked. An attempt
	// that fails after that is remembered, for the window above.
	var charged, succeeded bool
	defer func() {
		if !charged {
			return
		}
		m.mu.Lock()
		if live, exists := m.runs[id]; exists && live.instance == current.instance {
			live.lastMemoryCheckpointFailed = !succeeded
		}
		m.mu.Unlock()
	}()

	if err := m.makeMemoryRoom(ctx, m.MemoryImages.MemoryNeedsBytes(current.limits.MemoryMB)); err != nil {
		m.log.Warn("pool space could not be checked before memory checkpoint", "id", id, "error", err)
	}

	ref := m.newSnapshotRef()
	memImg, pause, note, err := rmk.SaveMemoryCheckpoint(ctx, id, current.ContainerID, ref)
	if err != nil || memImg == nil {
		// A capture that fails once the guest is paused (the hypervisor's
		// snapshot refused, a resume that did not answer) paused it for
		// nothing. It is charged as an attempt that fails later is, so that
		// a caller retrying in a loop does not pause the guest again and
		// again.
		if pause > 0 {
			m.mu.Lock()
			if live, exists := m.runs[id]; exists && live.instance == current.instance {
				live.lastMemoryCheckpointAt = m.now()
			}
			m.mu.Unlock()
			charged = true
		}
		if err != nil {
			return nil, err
		}
		m.releaseImages([]string{ref})
		if note == "" {
			note = "memory image was not saved"
		}
		return nil, fmt.Errorf("memory checkpoint failed: %s", note)
	}
	capturedAt := m.now()
	pauseMs := pause.Milliseconds()

	var (
		released       []string
		prevCpMem      *MemoryImage
		uploadBase     string
		uploadKey      string
		uploadTenant   string
		uploadBases    map[string]string
		origKID        string
		unpinUpload    func()
		localOnlyReply *CheckpointInfo
	)
	m.mu.Lock()
	live, exists := m.runs[id]
	if !exists || !sameVM(live, &current) {
		m.mu.Unlock()
		m.releaseImages([]string{ref})
		m.releaseMemory(memImg)
		return nil, ErrBusy
	}
	live.lastMemoryCheckpointAt = capturedAt
	charged = true
	live.lastCapturedAt = capturedAt
	live.lastCapturedPauseMs = pauseMs
	live.checkpoints = append(live.checkpoints, ref)
	for len(live.checkpoints) > maxLocalCheckpoints {
		oldest := live.checkpoints[0]
		live.checkpoints = live.checkpoints[1:]
		if oldest != live.base && oldest != ref {
			released = append(released, oldest)
		}
	}
	prevCpMem = live.checkpointMemory
	live.checkpointMemory = memImg
	if m.OffHost == nil {
		info := &CheckpointInfo{
			At:          capturedAt,
			Snapshot:    localSnapshotID(ref),
			PauseMs:     pauseMs,
			Memory:      true,
			MemoryImage: memImg.ID,
		}
		live.lastCheckpoint = info
		localOnlyReply = cloneCheckpointInfo(info)
	} else {
		uploadBase = live.base
		uploadKey = live.remoteKey
		uploadTenant = live.tenant
		uploadBases = cloneBases(live.remoteBases)
		origKID = live.remoteKID
		unpinUpload = m.pinLocked(ref, uploadBase)
	}
	m.mu.Unlock()

	if unpinUpload != nil {
		defer unpinUpload()
	}
	endCapture()
	m.releaseImages(released)
	m.releaseMemory(prevCpMem)
	m.persist()

	if localOnlyReply != nil {
		m.log.Info("explicit memory checkpoint captured locally", "id", id, "snapshot", localOnlyReply.Snapshot, "memoryImage", memImg.ID, "pauseMs", pauseMs)
		succeeded = true
		return localOnlyReply, nil
	}

	uploadCtx, cancelUpload := context.WithTimeout(ctx, m.publishTimeout())
	defer cancelUpload()
	uploaded, err := m.upload(uploadCtx, UploadRequest{
		Run:     id,
		Ref:     ref,
		Base:    uploadBase,
		Key:     uploadKey,
		Purpose: PurposeStop,
		Tenant:  uploadTenant,
		Bases:   uploadBases,
	})
	if err != nil {
		return nil, err
	}
	custodyOn := m.custody() != nil
	if custodyOn && (uploaded.KID == "" || uploaded.StreamSHA256 == "") {
		return nil, fmt.Errorf("%w: uploaded checkpoint snapshot %s has no authenticated custody pin", ErrRemoteUnavailable, uploaded.ID)
	}
	writeKey := uploaded.Key
	if writeKey == "" {
		writeKey = uploadKey
	}
	remoteMem, err := m.uploadMemoryImage(uploadCtx, id, ref, uploaded.ID, writeKey, uploadTenant, memImg)
	if err != nil {
		return nil, fmt.Errorf("upload memory checkpoint image: %w", err)
	}
	if remoteMem == nil {
		return nil, errors.New("off-host memory uploads are not supported by this remote service")
	}

	// Phase 2b: serialize record advance behind checkpointAdvancing.
	m.mu.Lock()
	live, exists = m.runs[id]
	if !exists || !sameVM(live, &current) ||
		live.removing || live.exclusive || (live.Remote != nil && live.Remote.State == RemoteSuperseded) {
		m.mu.Unlock()
		return nil, ErrBusy
	}
	if custodyOn && origKID != "" && live.remoteKID != origKID {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: run %s key rotated during memory checkpoint upload", ErrBusy, id)
	}
	advDone := make(chan struct{})
	live.checkpointAdvancing = true
	live.checkpointAdvanceDone = advDone
	var advOnce sync.Once
	endAdvance := func() {
		advOnce.Do(func() {
			m.mu.Lock()
			if live, exists := m.runs[id]; exists && live.checkpointAdvanceDone == advDone {
				live.checkpointAdvancing = false
				live.checkpointAdvanceDone = nil
			}
			m.mu.Unlock()
			close(advDone)
		})
	}

	generation := live.remoteGen
	if writeKey == "" {
		writeKey = live.remoteKey
	}
	prevPinKID, prevPinSHA := live.remotePinKID, live.remotePinSHA256
	prevRemoteMem := live.remoteMemory
	setPinKID, setPinSHA := prevPinKID, prevPinSHA
	if uploaded.KID != "" || uploaded.StreamSHA256 != "" {
		live.remotePinKID, live.remotePinSHA256 = uploaded.KID, uploaded.StreamSHA256
		setPinKID, setPinSHA = uploaded.KID, uploaded.StreamSHA256
	}
	live.remoteMemory = cloneRemoteMemoryMeta(remoteMem)
	payload := m.remotePayloadLocked(live)
	ports := slices.Clone(live.accessPorts)
	writeTenant := live.tenant
	if generation == 0 {
		live.firstRecordTried = true
	}
	m.mu.Unlock()
	defer endAdvance()

	advCtx, cancelAdv := context.WithTimeout(ctx, checkpointAdvanceTimeout)
	landedGen, writtenKey, advErr := m.advanceCheckpointRecord(advCtx, id, generation, ref, remoteMem.ID, payload, writeKey, writeTenant, origKID)
	cancelAdv()
	if advErr != nil {
		m.restoreCheckpointPin(&current, setPinKID, setPinSHA, prevPinKID, prevPinSHA, prevRemoteMem)
		endAdvance()
		if errors.Is(advErr, ErrRemoteConflict) {
			recCtx, cancelRec := context.WithTimeout(context.WithoutCancel(ctx), checkpointAdvanceTimeout)
			_ = m.reconcileRun(recCtx, id, false)
			cancelRec()
		}
		return nil, remoteErr(advErr)
	}

	m.mu.Lock()
	if live, exists := m.runs[id]; exists && sameVM(live, &current) {
		if landedGen > live.remoteGen {
			live.remoteGen = landedGen
		}
		live.remoteHeld = true
		if writtenKey != "" {
			live.remoteKey = writtenKey
			if kid := kidFromWrapped(writtenKey); kid != "" {
				live.remoteKID = kid
				live.remoteLegacy = false
			}
		}
		recordCarriesPortsLocked(live, ports)
	}
	m.mu.Unlock()
	endAdvance()
	m.persist()

	if err := m.OffHost.Verify(uploadCtx, ref); err != nil {
		return nil, err
	}
	if ohm := m.offHostMemory(); ohm != nil {
		if vErr := ohm.VerifyMemory(uploadCtx, remoteMem.ID); vErr != nil {
			m.log.Warn("memory checkpoint verification failed after record advance; disk snapshot remains durable", "id", id, "image", remoteMem.ID, "error", vErr)
		}
	}

	info := &CheckpointInfo{
		At:                capturedAt,
		Snapshot:          uploaded.ID,
		PauseMs:           pauseMs,
		StoredBytes:       uploaded.StoredBytes,
		Incremental:       uploaded.Incremental,
		Memory:            true,
		MemoryImage:       remoteMem.ID,
		MemoryStoredBytes: remoteMem.StoredBytes,
	}
	var releaseOldBase []string
	m.mu.Lock()
	if live, exists := m.runs[id]; exists && sameVM(live, &current) &&
		!live.removing && !live.exclusive {
		if live.base != "" && live.base != ref && !slices.Contains(live.checkpoints, live.base) {
			releaseOldBase = append(releaseOldBase, live.base)
		}
		live.base = ref
		live.lastCheckpoint = info
		if live.checkpointInterval > 0 {
			live.nextCheckpointAt = m.now().Add(live.checkpointInterval)
		}
	}
	m.mu.Unlock()
	m.releaseImages(releaseOldBase)
	m.persist()

	m.log.Info("explicit memory checkpoint durable",
		"id", id, "generation", landedGen, "snapshot", uploaded.ID, "memoryImage", remoteMem.ID,
		"pauseMs", pauseMs, "storedBytes", uploaded.StoredBytes, "memoryStoredBytes", remoteMem.StoredBytes)
	succeeded = true
	return cloneCheckpointInfo(info), nil
}

// dueCheckpoints returns the sorted IDs of running runs whose checkpoint
// cadence has elapsed and are not already uploading a checkpoint.
func (m *Manager) dueCheckpoints() []string {
	now := m.now()
	var due []string
	m.mu.Lock()
	for id, current := range m.runs {
		if current.State != StateRunning || current.checkpointInterval <= 0 || m.uploadingLocked(id) || current.checkpointAdvancing {
			continue
		}
		if current.nextCheckpointAt.IsZero() {
			current.nextCheckpointAt = now.Add(current.checkpointInterval)
			continue
		}
		if !now.Before(current.nextCheckpointAt) {
			due = append(due, id)
		}
	}
	m.mu.Unlock()
	sort.Strings(due)
	return due
}

// CheckpointDue checks every running run whose checkpoint cadence has elapsed
// and runs periodic disk checkpoints synchronously (at most checkpointParallel
// at once). Exposed for tests.
func (m *Manager) CheckpointDue(ctx context.Context) int {
	due := m.dueCheckpoints()
	if len(due) == 0 {
		return 0
	}
	slots := make(chan struct{}, checkpointParallel)
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		taken int
	)
	for _, id := range due {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return taken
		}
		wg.Add(1)
		go func(runID string) {
			defer func() { <-slots; wg.Done() }()
			if _, ok, err := m.CheckpointRun(ctx, runID); err == nil && ok {
				mu.Lock()
				taken++
				mu.Unlock()
			}
		}(id)
	}
	wg.Wait()
	return taken
}

// StartCheckpointer ticks periodically and dispatches due disk checkpoints
// asynchronously into a bounded worker pool so one slow upload never stalls
// other runs' checkpoints (S4). A no-op when CheckpointInterval <= 0.
func (m *Manager) StartCheckpointer(ctx context.Context) {
	if m.CheckpointInterval <= 0 {
		return
	}
	tick := min(m.CheckpointInterval/4, 15*time.Second)
	if tick < time.Second {
		tick = time.Second
	}
	slots := make(chan struct{}, checkpointParallel)
	ticker := time.NewTicker(tick)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, id := range m.dueCheckpoints() {
					select {
					case slots <- struct{}{}:
						go func(runID string) {
							defer func() { <-slots }()
							_, _, _ = m.CheckpointRun(ctx, runID)
						}(id)
					default:
						// All worker slots are busy; remaining due runs are
						// picked up on the next tick.
					}
				}
			}
		}
	}()
}
