package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"time"
)

// DefaultPublishTimeout bounds one upload or restore of a snapshot.
const DefaultPublishTimeout = 2 * time.Hour

// Local cache policies: what happens to the local copy of a snapshot
// once it is durable in remote storage.
const (
	// LocalKeep keeps it, so a resume on the same host needs no
	// download; it goes when the pool runs short (OffHost.Pressure).
	LocalKeep = "keep"
	// LocalDrop removes it at once.
	LocalDrop = "drop"
)

// DefaultTransfers is how many uploads and restores a daemon runs at
// once. Each holds about (parallel + 1) chunks in memory, whatever the
// size of the disk; fifty stops in the same second must not be fifty
// times that.
const DefaultTransfers = 4

// transferSlot waits for one of the daemon's transfers. One of them is
// never taken by an upload (when there is more than one): a resume that
// has to fetch its snapshot is a caller waiting, with the run already
// claimed for this daemon, and must not stand behind as many uploads as
// there are transfers, each of which may take hours.
func (m *Manager) transferSlot(ctx context.Context, upload bool) (release func(), err error) {
	m.transferOnce.Do(func() {
		slots := m.Transfers
		if slots <= 0 {
			slots = DefaultTransfers
		}
		m.transfers = make(chan struct{}, slots)
		m.uploads = make(chan struct{}, max(slots-1, 1))
	})
	if upload {
		select {
		case m.uploads <- struct{}{}:
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for one of this daemon's %d uploads to remote storage: %w", cap(m.uploads), ctx.Err())
		}
	}
	select {
	case m.transfers <- struct{}{}:
	case <-ctx.Done():
		if upload {
			<-m.uploads
		}
		return nil, fmt.Errorf("waiting for one of this daemon's %d transfers with remote storage: %w", cap(m.transfers), ctx.Err())
	}
	return func() {
		<-m.transfers
		if upload {
			<-m.uploads
		}
	}, nil
}

// upload is OffHost.Upload as one of the daemon's transfers.
func (m *Manager) upload(ctx context.Context, req UploadRequest) (UploadResult, error) {
	release, err := m.transferSlot(ctx, true)
	if err != nil {
		return UploadResult{}, err
	}
	defer release()
	return m.OffHost.Upload(ctx, req)
}

// restore is OffHost.Ensure as one of the daemon's transfers.
func (m *Manager) restore(ctx context.Context, ref string) error {
	release, err := m.transferSlot(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	return m.OffHost.Ensure(ctx, ref)
}

// pin keeps snapshots on this host while something that holds no run
// (an upload that let its run go) still reads them: a release in the
// meantime is put off until the unpin. "" is ignored.
func (m *Manager) pin(refs ...string) (unpin func()) {
	m.mu.Lock()
	for _, ref := range refs {
		if ref != "" {
			m.pins[ref]++
		}
	}
	m.mu.Unlock()
	return func() {
		var due []string
		m.mu.Lock()
		for _, ref := range refs {
			if ref == "" {
				continue
			}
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
	}
}

func (m *Manager) publishTimeout() time.Duration {
	if m.PublishTimeout > 0 {
		return m.PublishTimeout
	}
	return DefaultPublishTimeout
}

// remoteView is the stopped form of a run for its remote record: what
// another daemon needs to resume it. Caller holds Manager.mu.
func (m *Manager) remotePayloadLocked(current *Run) []byte {
	record := stoppedStateRun(current)
	// These are this host's own business: the reference is spelled per
	// host and travels as the record's snapshot, and the rest describes
	// this daemon's copy.
	record.Snapshot, record.Base, record.Remote = "", "", nil
	record.Checkpoints = nil
	record.RemoteGen, record.RemoteHeld, record.RemoteKey = 0, false, ""
	record.RemoteKID, record.RemoteLegacy, record.RemoteWasDurable, record.RemoteBases = "", false, false, nil
	// Whether the run moved is this daemon's to know; wherever the record
	// is read it has moved.
	record.AccessMoved, record.AccessDirty, record.FirstRecordTried = false, false, false
	// A memory image is this host's own (memory.go): under this host's
	// secret, in this host's pool. Another daemon has no use for it.
	record.Memory = nil
	payload, err := json.Marshal(record)
	if err != nil {
		// A run that was built from validated parts always marshals.
		m.log.Error("run not encodable for its remote record", "id", current.ID, "error", err)
	}
	return payload
}

// setRemoteLocked replaces a run's remote state. Caller holds Manager.mu.
func setRemoteLocked(live *Run, state RemoteState) {
	state.Generation = live.remoteGen
	live.Remote = &state
}

// publishHeld makes a stopped run durable: its snapshot is uploaded (as
// little of it as the run's previous upload allows), and then the run's
// record is moved on to "stopped". Only when both are in remote storage,
// and the snapshot has been looked at again after the record names it,
// is the run reported durable, and only then does this host let go of
// the previous upload. Any failure leaves the run stopped here with its
// snapshot, marked as not durable, to be retried.
//
// The second look is what closes the last window of a collection on
// another daemon: until a record names the snapshot, what its stream
// builds on is protected only by the manifest being new.
//
// The caller holds the run's exclusivity, and decides with ctx how long
// the upload may take: an upload that is cut off is a failed one.
func (m *Manager) publishHeld(ctx context.Context, id string) error {
	m.mu.Lock()
	live, ok := m.runs[id]
	if !ok || live.State != StateStopped ||
		(live.Remote != nil && (live.Remote.State == RemoteDurable || live.Remote.State == RemoteSuperseded)) {
		// A run with no remote state at all is publishable: a registry
		// written before remote storage was configured has stopped runs
		// like that.
		m.mu.Unlock()
		return nil
	}
	snapshot, base, key, generation := live.snapshot, live.base, live.remoteKey, live.remoteGen
	tenant, bases := live.tenant, cloneBases(live.remoteBases)
	localMem := live.memory
	local := live.Remote == nil || live.Remote.Local
	previous := ""
	if live.Remote != nil && live.Remote.State == RemoteFailed {
		previous = live.Remote.Error
	}
	live.remotePinKID, live.remotePinSHA256 = "", ""
	payload := m.remotePayloadLocked(live)
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, m.publishTimeout())
	defer cancel()
	uploaded, err := m.upload(ctx, UploadRequest{Run: id, Ref: snapshot, Base: base, Key: key, Purpose: PurposeStop, Tenant: tenant, Bases: bases})
	reason := ""
	// accepted is a record of this same stop that advanceStopped found
	// already written and took as this publish's (nil: it wrote its own).
	var accepted *RemoteRecord
	var remoteMem *RemoteMemoryMeta
	memSnapID := ""
	if err == nil {
		key = uploaded.Key
		if localMem != nil && m.remoteMemoryKeeper() != nil && m.offHostMemory() != nil {
			uploadedMem, memErr := m.uploadMemoryImage(ctx, id, snapshot, uploaded.ID, key, tenant, localMem)
			if memErr != nil {
				m.log.Warn("off-host memory image upload failed; continuing disk-only publish", "id", id, "image", localMem.ID, "error", memErr)
			} else if uploadedMem != nil {
				remoteMem = uploadedMem
				memSnapID = uploadedMem.ID
				payload = withRemoteMemoryPayload(payload, remoteMem)
			}
		}
		generation, key, reason, accepted, err = m.advanceStopped(ctx, id, generation, snapshot, memSnapID, payload, key, tenant)
		if accepted != nil {
			// The record that stands is one this publish did not write:
			// its word on the memory is the registry's, not this attempt's.
			// Else the registry would name an image the record does not
			// (one collection then takes), or miss one it does.
			memSnapID, remoteMem = accepted.MemorySnapshot, nil
			if named := recordMemoryOf(accepted.Payload); named != nil && named.ID == memSnapID {
				remoteMem = named
			}
		}
	}
	if err == nil {
		// Named by its record now. Whole, still, with all it builds on?
		err = m.OffHost.Verify(ctx, snapshot)
		if err == nil && memSnapID != "" {
			if ohm := m.offHostMemory(); ohm != nil {
				if vErr := ohm.VerifyMemory(ctx, memSnapID); vErr != nil {
					m.log.Warn("off-host memory image verification failed after record advance; disk snapshot remains durable", "id", id, "image", memSnapID, "error", vErr)
				}
			}
		}
	}

	now := m.now()
	m.mu.Lock()
	live, ok = m.runs[id]
	if !ok {
		m.mu.Unlock()
		return err
	}
	var released []string
	switch {
	case err == nil:
		live.remoteGen = generation + 1
		live.remoteHeld = false
		live.remoteKey = key
		live.remoteMemory = cloneRemoteMemoryMeta(remoteMem)
		if kid := kidFromWrapped(key); kid != "" {
			live.remoteKID = kid
			live.remoteLegacy = false
		}
		if accepted != nil && m.access != nil {
			// The record of this stop is one this daemon did not write
			// in this publish (another daemon's write of the same stop,
			// or an earlier write of its own whose answer was lost): it
			// is newer than this daemon's view of the run, and its
			// access state is taken by the one rule.
			if record, ok := recordAccessOf(accepted.Payload); ok {
				m.reconcileAccessFromRecordLocked(live, record, true)
			}
		}
		setRemoteLocked(live, RemoteState{State: RemoteDurable, Snapshot: uploaded.ID, MemorySnapshot: memSnapID, Local: local, StoredBytes: uploaded.StoredBytes,
			UploadMs: uploaded.Took.Milliseconds(), Incremental: uploaded.Incremental, DurableAt: &now})
		// The next upload builds on this one; the one before is done.
		if live.base != "" && live.base != live.snapshot {
			released = append(released, live.base)
		}
		live.base = ""
	case errors.Is(err, ErrRemoteConflict):
		setRemoteLocked(live, RemoteState{State: RemoteSuperseded, Local: local, Error: reason})
	case errors.Is(err, ErrRemoteNeedKey) && m.OffHost.Pushed():
		var next RemoteState
		if live.Remote != nil {
			next = *live.Remote
		}
		if live.Remote == nil || live.Remote.State != RemoteNeedsKey {
			live.remoteWasDurable = live.Remote != nil && live.Remote.State == RemoteDurable
		}
		next.State = RemoteNeedsKey
		next.Local = local
		next.Error = err.Error()
		setRemoteLocked(live, next)
	default:
		damage := damageOf(err)
		if damage == nil && live.Remote != nil && !errors.Is(err, ErrRemoteIncomplete) {
			// Not a verdict (storage did not answer): what was known
			// about the damage still holds.
			damage = live.Remote.Damage
		}
		setRemoteLocked(live, RemoteState{State: RemoteFailed, Local: local, Error: err.Error(), Damage: damage})
	}
	m.mu.Unlock()
	m.releaseImages(released)
	m.persist()
	if err == nil {
		err = m.publishAccessSince(ctx, id, local)
	}
	switch {
	case err == nil:
		m.log.Info("stopped run is durable off the host", "id", id, "generation", generation+1, "storedBytes", uploaded.StoredBytes,
			"streamBytes", uploaded.StreamBytes, "incremental", uploaded.Incremental, "already", uploaded.Already, "took", uploaded.Took.String())
		if m.LocalCache == LocalDrop {
			m.evictHeld(ctx, id)
		}
	case errors.Is(err, ErrRemoteConflict):
		m.log.Error("a stopped run's record in remote storage moved on without this copy; it is kept and can only be forked or deleted", "id", id, "reason", reason, "error", err)
	case previous == err.Error():
		// Said already, in these words; the run's own `remote` says it
		// for as long as it is true.
	case !local:
		m.log.Error("STOPPED RUN AT RISK: its snapshot is not whole in remote storage and this host has no copy of it", "id", id, "error", err)
	default:
		m.log.Error("stopped run is not durable off the host; its snapshot is kept here and the upload is retried", "id", id, "error", err)
	}
	return err
}

// publishAccessSince brings the record a publish just landed in step with
// the run's live access state. It compares with the record itself, not
// with the publish's payload: the record can be an older write of this
// same stop (its answer was lost, and advanceStopped took it as this
// publish's), carrying access state from before changes answered since;
// and a revoke or port change made while the upload ran is not in the
// payload either. writeAccessHeld reads the newest record and writes
// only what differs. The caller holds the run's exclusivity. A failure
// fails the publish: the run is not durable until its record says what
// this daemon answered, and the retry writes it from the live run.
func (m *Manager) publishAccessSince(ctx context.Context, id string, local bool) error {
	if m.access == nil {
		return nil
	}
	err := m.writeAccessHeld(ctx, id)
	if err == nil {
		return nil
	}
	err = fmt.Errorf("the run's access state changed during its publish and is not in its record: %w", err)
	m.mu.Lock()
	if live, ok := m.runs[id]; ok {
		setRemoteLocked(live, RemoteState{State: RemoteFailed, Local: local, Error: err.Error()})
	}
	m.mu.Unlock()
	m.persist()
	return err
}

// advanceStopped writes "stopped, with this snapshot" as the generation
// after the one this daemon knows, and returns the generation it wrote
// after. A conflict is looked into before it is believed:
//
//   - the newest record is this very write (its answer was lost), or
//     any daemon's "stopped" with this same snapshot: done;
//   - the run has no record at all, or the newest one is this daemon's
//     own and not "destroyed" (the registry lost track of a generation it
//     wrote: a crash between a claim and its note, a registry rewritten
//     by a binary that does not know the fields, records lost and put
//     back): nobody else has moved the run, so it is written again from
//     where the record is;
//   - anything else stands, and reason says what it was. Only a record
//     another daemon wrote is a takeover.
func (m *Manager) advanceStopped(ctx context.Context, id string, generation uint64, snapshot, memorySnapshot string, payload []byte, key, tenant string) (uint64, string, string, *RemoteRecord, error) {
	var err error
	for try := 0; ; try++ {
		if generation == 0 {
			// The run's first record: noted on disk before the write
			// (write-ahead, every time: an earlier note may not have
			// landed). A daemon that dies after the record lands, before
			// it notes the generation, finds the run unconfirmed after
			// its restart (unconfirmedPublishLocked), and so does one
			// whose answer is lost. No write without the note.
			m.mu.Lock()
			if live, ok := m.runs[id]; ok {
				live.firstRecordTried = true
			}
			m.mu.Unlock()
			if noteErr := m.persistNow(); noteErr != nil {
				return generation, key, "", nil, fmt.Errorf("%w: noting the run's first record: %v", ErrRemoteUnavailable, noteErr)
			}
		}
		var written string
		written, err = m.OffHost.Advance(ctx, RemoteRecord{Run: id, Generation: generation + 1, State: RecordStopped, Snapshot: snapshot, MemorySnapshot: memorySnapshot, Payload: payload, Key: key, Tenant: tenant})
		if err == nil {
			return generation, written, "", nil, nil
		}
		if !errors.Is(err, ErrRemoteConflict) {
			return generation, key, "", nil, err
		}
		latest, latestErr := m.OffHost.Latest(ctx, id)
		switch {
		case errors.Is(latestErr, ErrNotFound):
			if try > 0 {
				return generation, key, "the run's record keeps changing", nil, err
			}
			m.log.Error("a run's record is gone from remote storage; writing it again", "id", id, "known", generation)
			generation = 0
		case latestErr != nil:
			// Cannot tell what the conflict is: not a verdict.
			return generation, key, "", nil, fmt.Errorf("%w: %v", ErrRemoteUnavailable, latestErr)
		case latest.State == RecordStopped && latest.Snapshot == snapshot && latest.Generation > generation:
			// The newest record already says what this write would have:
			// this very write, or another daemon's of the same stop (it
			// gave the run back after a resume that failed, repaired it,
			// or rotated its key). Nothing moved on without this copy.
			// Its payload may say more than this one (the caller takes
			// its access state).
			accepted := latest
			return latest.Generation - 1, latest.Key, "", &accepted, nil
		case latest.Mine && latest.State == RecordDestroyed:
			return generation, key, "this daemon's own record says the run was destroyed", nil, err
		case latest.Mine && try == 0:
			m.log.Warn("this daemon wrote a run's newest record and did not know its generation; publishing from there", "id", id, "known", generation, "remote", latest.Generation, "state", latest.State)
			generation = latest.Generation
			if latest.Key != "" {
				key = latest.Key
			}
		case latest.Mine:
			return generation, key, "the run's record keeps changing", nil, err
		default:
			return generation, key, fmt.Sprintf("daemon %s wrote generation %d (%s)", latest.Owner, latest.Generation, latest.State), nil, err
		}
	}
}

// recordMemoryOf is the memory image a record's sealed payload names,
// when it names a usable one.
func recordMemoryOf(payload []byte) *RemoteMemoryMeta {
	if len(payload) == 0 {
		return nil
	}
	var stored stateRun
	if err := json.Unmarshal(payload, &stored); err != nil || stored.RemoteMemory == nil || !validRemoteMemoryMeta(*stored.RemoteMemory) {
		return nil
	}
	return cloneRemoteMemoryMeta(stored.RemoteMemory)
}

// publishPending retries every stopped run that is not durable yet.
// That includes runs with no remote state at all: a registry written
// before remote storage was configured has stopped runs that were never
// uploaded, and without this they would never reach another host. A run
// whose uploads keep failing verification the same way waits longer
// between tries (backoffDue).
func (m *Manager) publishPending(ctx context.Context) {
	owed := map[string]string{}
	m.mu.Lock()
	for id, current := range m.runs {
		if current.State == StateStopped && (current.Remote == nil || current.Remote.State == RemotePending || current.Remote.State == RemoteFailed) {
			owed[id] = stopUploadKey(id, current.snapshot)
		}
	}
	// A wait belongs to one stop's upload: a run destroyed, resumed or
	// stopped again since has none.
	live := map[string]bool{}
	for _, key := range owed {
		live[key] = true
	}
	for key := range m.backoff {
		if strings.HasPrefix(key, "run:") && !live[key] {
			delete(m.backoff, key)
		}
	}
	m.mu.Unlock()
	ids := make([]string, 0, len(owed))
	for id := range owed {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		key := owed[id]
		if !m.backoffDue(key) {
			continue
		}
		_, release, err := m.beginStopped(id)
		if err != nil {
			continue
		}
		err = m.publishHeld(ctx, id)
		release()
		m.noteUploadOutcome(key, err)
	}
}

// stopUploadKey names the upload of one stop for the backoff: the run and
// the snapshot it is uploading.
func stopUploadKey(id, snapshot string) string { return "run:" + id + "@" + snapshot }

// Backoff of retried uploads. A service that reports sizes differently
// from what was written (or that loses what was just written) fails
// every upload after the whole stream has gone up, and the upkeep would
// send it again every round, for good. The same verification failure a
// second time in a row makes the upkeep wait before the next try,
// doubling up to a ceiling; any other outcome ends the wait. A stop, a
// snapshot request or a resume is never held back: only the upkeep's own
// retries are.
const (
	uploadBackoffBase = 5 * time.Minute
	uploadBackoffMax  = 6 * time.Hour
)

type uploadBackoff struct {
	err      string
	failures int
	next     time.Time
}

// backoffDue reports whether the upkeep may retry the upload keyed so.
func (m *Manager) backoffDue(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.backoff[key]
	return state == nil || !m.now().Before(state.next)
}

// noteUploadOutcome records how a retried upload went. Only a failure
// of the check after an upload — a verdict (ErrRemoteIncomplete) or a
// listing that does not show what was written (ErrRemoteListing) —
// repeated word for word is backed off: storage that cannot be reached
// costs nothing to retry and must be retried at once when it is back,
// and a failure that changes is worth trying again at once.
func (m *Manager) noteUploadOutcome(key string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil || !(errors.Is(err, ErrRemoteIncomplete) || errors.Is(err, ErrRemoteListing)) {
		delete(m.backoff, key)
		return
	}
	if m.backoff == nil {
		m.backoff = map[string]*uploadBackoff{}
	}
	state := m.backoff[key]
	if state == nil || state.err != err.Error() {
		m.backoff[key] = &uploadBackoff{err: err.Error(), failures: 1, next: m.now()}
		return
	}
	state.failures++
	delay := uploadBackoffBase << min(state.failures-2, 16)
	if delay <= 0 || delay > uploadBackoffMax {
		delay = uploadBackoffMax
	}
	state.next = m.now().Add(delay)
	m.log.Error("an upload failed verification the same way again; the upkeep waits before the next try (is remote storage reporting sizes differently from what was written?)",
		"upload", key, "failures", state.failures, "wait", delay.String(), "error", state.err)
}

// hasLocal reports whether this host has a snapshot. Without remote
// storage every snapshot the registry names is local.
func (m *Manager) hasLocal(ctx context.Context, ref string) bool {
	if m.OffHost == nil {
		return true
	}
	has, err := m.OffHost.HasLocal(ctx, ref)
	return err != nil || has
}

// evictHeld drops the local copy of a durable stopped run's snapshot.
// Another run that still needs the snapshot here (a fork that booted
// from it) keeps it. The caller holds the run's exclusivity.
//
// "Durable" in the registry is what was true when it was written. The
// copy about to go is the only other one, so remote storage is asked
// again first: the snapshot whole, with all it builds on, and the run's
// record there at the generation this daemon knows.
func (m *Manager) evictHeld(ctx context.Context, id string) bool {
	m.mu.Lock()
	live, ok := m.runs[id]
	if !ok || live.State != StateStopped || live.Remote == nil || live.Remote.State != RemoteDurable || !live.Remote.Local {
		m.mu.Unlock()
		return false
	}
	ref, generation := live.snapshot, live.remoteGen
	shared := m.imageHolderLocked(ref, id) != "" || m.pins[ref] > 0
	m.mu.Unlock()
	if shared {
		return false
	}
	has, err := m.OffHost.HasLocal(ctx, ref)
	if err != nil {
		return false
	}
	if has {
		if !m.confirmDurable(ctx, id, ref, generation) {
			return false
		}
		// Evict any paused VM still cloned from ref before dropping the local
		// snapshot so ZFS does not promote the paused volume and strand space
		// or break future incremental sends.
		m.evictPaused(ctx, id)
		if err := m.tryRemoveImage(ref); err != nil {
			m.log.Error("local copy of a durable snapshot not dropped", "id", id, "image", ref, "error", err)
			return false
		}
	}
	m.mu.Lock()
	if live, ok := m.runs[id]; ok && live.Remote != nil {
		state := *live.Remote
		state.Local = false
		live.Remote = &state
	}
	m.mu.Unlock()
	m.persist()
	m.log.Info("local copy of a durable snapshot dropped; a resume here restores it from remote storage", "id", id, "image", ref)
	return true
}

// confirmDurable asks remote storage whether a run this daemon calls
// durable is: its snapshot whole, and its record there at the generation
// this daemon knows. A run that is not is marked so (and published
// again from the local copy at the next upkeep); storage that cannot be
// asked confirms nothing.
func (m *Manager) confirmDurable(ctx context.Context, id, ref string, generation uint64) bool {
	if err := m.OffHost.Verify(ctx, ref); err != nil {
		if errors.Is(err, ErrRemoteIncomplete) {
			m.notDurable(id, ref, generation, generation, err.Error(), damageOf(err))
		}
		return false
	}
	// The generation is in the record's public section: no hold key is
	// needed to ask.
	latest, err := m.remoteLatest(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		m.notDurable(id, ref, generation, 0, "the run's record is gone from remote storage", nil)
		return false
	case err != nil:
		return false
	case latest.Generation < generation:
		m.notDurable(id, ref, generation, latest.Generation, fmt.Sprintf("remote storage has generation %d of the run's record, and this daemon wrote %d", latest.Generation, generation), nil)
		return false
	}
	// A newer generation is another daemon's doing, which the sync sorts
	// out; it is no reason to drop the copy now.
	return latest.Generation == generation
}

// notDurable takes back "durable" for a stopped run that remote storage
// turned out not to hold: the run is failed, with the reason, and is
// published again at the next upkeep from the generation the record is
// really at. Nothing is deleted. A run that changed since the check
// began is left alone.
func (m *Manager) notDurable(id, ref string, known, actual uint64, reason string, damage *RemoteDamage) {
	m.mu.Lock()
	live, ok := m.runs[id]
	if !ok || live.State != StateStopped || live.snapshot != ref || live.remoteGen != known ||
		live.Remote == nil || live.Remote.State != RemoteDurable {
		m.mu.Unlock()
		return
	}
	local := live.Remote.Local
	live.remoteGen = actual
	setRemoteLocked(live, RemoteState{State: RemoteFailed, Snapshot: live.Remote.Snapshot, Local: local, Error: reason, Damage: damage})
	m.mu.Unlock()
	m.persist()
	if local {
		m.log.Error("a stopped run reported durable is not whole in remote storage; it is no longer reported durable and is uploaded again from this host's copy", "id", id, "image", ref, "reason", reason)
	} else {
		m.log.Error("STOPPED RUN AT RISK: reported durable, not whole in remote storage, and this host has no copy; it is no longer reported durable", "id", id, "image", ref, "reason", reason)
	}
}

// evictUnderPressure drops local copies of durable stopped runs, the
// longest stopped first, while the pool is short of space.
func (m *Manager) evictUnderPressure(ctx context.Context) {
	// A memory image is the first thing a pool under pressure loses:
	// before any local copy of a disk snapshot, which is a run's.
	m.evictMemoryUnderPressure(ctx)
	pressed, err := m.OffHost.Pressure(ctx)
	if err != nil || !pressed {
		return
	}
	var candidates []*Run
	for _, current := range m.List() {
		if current.State == StateStopped && current.Remote != nil && current.Remote.State == RemoteDurable && current.Remote.Local {
			candidates = append(candidates, current)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].StoppedAt.Before(*candidates[j].StoppedAt) })
	for _, candidate := range candidates {
		_, release, err := m.beginStopped(candidate.ID)
		if err != nil {
			continue
		}
		m.evictHeld(ctx, candidate.ID)
		release()
		if pressed, err := m.OffHost.Pressure(ctx); err != nil || !pressed {
			return
		}
	}
}

// ensureLocal makes sure a snapshot is on this host before something
// boots from it. fetched says this daemon materialized the snapshot
// itself: false when it was already here (and so may be one a caller
// owns, which must stay after the run), and when nothing could be
// proven either way.
func (m *Manager) ensureLocal(ctx context.Context, ref string) (fetched bool, err error) {
	if m.OffHost == nil || !m.ownsSnapshotRef(ref) {
		return false, nil
	}
	if has, err := m.OffHost.HasLocal(ctx, ref); err == nil {
		if has {
			return false, nil
		}
		fetched = true
	}
	ctx, cancel := context.WithTimeout(ctx, m.publishTimeout())
	defer cancel()
	if err := m.restore(ctx, ref); err != nil {
		return false, err
	}
	return fetched, nil
}

// adoptLocked builds the stopped run a remote record describes. held says
// the record is one this daemon holds as "running" (a takeover, or a
// resume a crash interrupted): the run is then stopped here and not yet
// stopped there.
func (m *Manager) adopt(ctx context.Context, record RemoteRecord, held bool) (*Run, error) {
	var stored stateRun
	if err := json.Unmarshal(record.Payload, &stored); err != nil {
		return nil, fmt.Errorf("remote record of run %s: %w", record.Run, err)
	}
	now := m.now()
	stored.ID = record.Run
	stored.State = StateStopped
	stored.Snapshot = record.Snapshot
	stored.Images, stored.Base = nil, ""
	// Never from a record (memory.go); said again here, where a record is
	// taken, so that one that carries an image still cannot bring one.
	stored.Memory = nil
	if !held || record.State != RecordRunning {
		stored.RemotePinKID, stored.RemotePinSHA256 = "", ""
	}
	if held || stored.StoppedAt == nil || stored.RetainUntil == nil {
		// Stopped as of now, as far as this daemon can say.
		retain := now.Add(m.StoppedRetention)
		stored.StoppedAt, stored.RetainUntil = &now, &retain
	} else {
		// Kept for as long as its writer meant, counted from when THIS
		// daemon first saw it and on this daemon's clock. The record's
		// own times are another daemon's: one daemon whose clock runs
		// ahead would otherwise reap the fleet's stopped runs early. The
		// daemon that stopped the run reaps it on time by its own clock;
		// the others never sooner.
		kept := stored.RetainUntil.Sub(*stored.StoppedAt)
		if kept <= 0 {
			kept = m.StoppedRetention
		}
		retain := now.Add(kept)
		stored.RetainUntil = &retain
	}
	adopted, err := stored.stoppedRun(m.ownsSnapshotRef)
	if err != nil {
		return nil, fmt.Errorf("remote record of run %s: %w", record.Run, err)
	}
	// The run's epoch and ports are the record's here: this builds a run
	// from the record alone. Callers that hold a copy of the run apply
	// reconcileAccessFromRecordLocked against it (replaceHeld,
	// adoptUnknown).
	adopted.remoteGen = record.Generation
	adopted.remoteHeld = held
	adopted.remoteKey = record.Key
	if m.custody() != nil {
		if record.Tenant != "" {
			adopted.tenant = record.Tenant
		} else if record.KID != "" && adopted.tenant == "" {
			adopted.tenant = DefaultTenant
		}
		adopted.remoteKID = record.KID
		adopted.remoteLegacy = record.KID == ""
	}
	// A run read from its remote record is not this daemon continuing its
	// own state: its next resume revokes the grants issued before it
	// moved (access.go). With access off nothing is marked (the registry
	// stays as it was); a run whose epoch is first set when access is
	// turned on starts at that moment anyway.
	if m.access != nil {
		adopted.accessMoved = true
		if adopted.accessEpoch == 0 {
			adopted.accessEpoch = m.accessFloor()
		}
	}
	if record.MemorySnapshot == "" || adopted.remoteMemory == nil || adopted.remoteMemory.ID != record.MemorySnapshot {
		adopted.remoteMemory = nil
	}
	memSnapID := ""
	if adopted.remoteMemory != nil {
		memSnapID = adopted.remoteMemory.ID
	}
	state := RemoteState{State: RemoteDurable, Snapshot: record.SnapshotID, MemorySnapshot: memSnapID, Local: m.hasLocal(ctx, record.Snapshot)}
	if held {
		state.State = RemotePending
	} else {
		at := record.WrittenAt
		state.DurableAt = &at
	}
	setRemoteLocked(adopted, state)
	return adopted, nil
}

// keepAccessFloor remembers a run's epoch before forgetHeld drops it,
// when it is ahead of the record it is dropped for (a revoke here whose
// write failed): if the run comes back here, it comes back no lower.
func (m *Manager) keepAccessFloor(id string, payload []byte) {
	if m.access == nil {
		return
	}
	var stored stateRun
	_ = json.Unmarshal(payload, &stored)
	m.mu.Lock()
	if live, ok := m.runs[id]; ok && live.accessEpoch > stored.AccessEpoch {
		m.accessFloors[id] = max(m.accessFloors[id], live.accessEpoch)
		m.log.Warn("a run dropped here had an access epoch above its record's; it is kept as a floor should the run come back", "id", id, "local", live.accessEpoch, "record", stored.AccessEpoch)
	}
	m.mu.Unlock()
}

// keepAccessFloorHeld is keepAccessFloor for a record whose access state
// cannot be read here (key custody: a hold key this host was not given):
// whatever the record says, this daemon's epoch is the run's floor, so
// that if the run comes back it comes back no lower.
func (m *Manager) keepAccessFloorHeld(id string) {
	if m.access == nil {
		return
	}
	m.mu.Lock()
	if live, ok := m.runs[id]; ok && live.accessEpoch > 0 {
		m.accessFloors[id] = max(m.accessFloors[id], live.accessEpoch)
	}
	m.mu.Unlock()
}

// pruneAccessFloor drops a run's epoch floor once its record says it
// was destroyed: a destroyed run never comes back (a run ID is never
// reused), so no epoch of it can matter again. Nothing else prunes a
// floor — a record that is merely not there may come back.
func (m *Manager) pruneAccessFloor(id string) {
	m.mu.Lock()
	_, had := m.accessFloors[id]
	delete(m.accessFloors, id)
	m.mu.Unlock()
	if had {
		m.persist()
	}
}

// pruneAccessFloors looks up every run with an epoch floor and prunes
// those whose record says destroyed.
func (m *Manager) pruneAccessFloors(ctx context.Context) {
	m.mu.Lock()
	ids := slices.Collect(maps.Keys(m.accessFloors))
	m.mu.Unlock()
	for _, id := range ids {
		if latest, err := m.remoteLatest(ctx, id); err == nil && latest.State == RecordDestroyed {
			m.pruneAccessFloor(id)
		}
	}
}

// forgetHeld drops a stopped run from this daemon: the record, and the
// local copies only it held. Remote storage is not touched. The caller
// holds the run's exclusivity.
func (m *Manager) forgetHeld(id string) {
	m.evictPaused(context.Background(), id)
	m.mu.Lock()
	live, ok := m.runs[id]
	if !ok {
		m.mu.Unlock()
		return
	}
	refs, memory := []string{live.snapshot, live.base}, live.memory
	delete(m.runs, id)
	m.mu.Unlock()
	m.execLog.dropRun(id)
	m.releaseImages(refs)
	m.releaseMemory(memory)
	m.persist()
}

// reconcileRun brings this daemon's view of one run in line with the
// run's newest remote record. It is how a daemon learns of a run stopped
// elsewhere, and that a run it knew was resumed, stopped again or
// destroyed elsewhere.
//
// It never discards the only copy of anything, and it deletes a local
// copy only on what remote storage SAYS: a record another daemon wrote
// that moves the run on, or a "destroyed" record. A record that is not
// there says nothing — a wrong bucket, a provider that lost objects and
// a run destroyed long ago all look the same — so the copy is kept and
// the run is published again. A local stop that was not yet durable is
// kept and marked superseded when the run moved on without it.
//
// takeover claims a run another daemon holds as running: the caller
// asserts that daemon is gone.
//
// Key custody, pushed mode: the record is first read as its public
// section alone (remoteLatest), which never needs a hold key this host
// may lack — a run that moved on under a newer key is exactly what this
// is there to see — and the payload is read only where a branch takes the
// run's state from the record. Where that key was not given, the answer
// wraps ErrRemoteNeedKey, the record's public section is still acted on
// as far as it goes, and nothing of the run here is changed.
func (m *Manager) reconcileRun(ctx context.Context, id string, takeover bool) error {
	_, err := m.reconcileRunAs(ctx, id, takeover, nil, "")
	return err
}

func (m *Manager) reconcileRunAs(ctx context.Context, id string, takeover bool, expect *RemoteExpect, expectTenant string) (reconciledRecord, error) {
	legacyRun := legacyRunOf(expect, id)
	latest, err := m.remoteLatestAs(ctx, id, legacyRun)
	missing := errors.Is(err, ErrNotFound)
	if err != nil && !missing {
		if errors.Is(err, ErrRemoteNeedKey) {
			return reconciledRecord{}, err
		}
		return reconciledRecord{}, fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
	}

	m.mu.Lock()
	local, known := m.runs[id]
	if _, dying := m.tombstones[id]; dying {
		m.mu.Unlock()
		return reconciledRecord{}, ErrNotFound
	}
	if _, forking := m.forking[id]; forking {
		// A fork's child: its record is written before it boots, and it
		// is in the registry only once it has. It is not a run a crash
		// lost.
		m.mu.Unlock()
		return reconciledRecord{}, ErrBusy
	}
	if !known {
		m.mu.Unlock()
		if missing {
			return reconciledRecord{}, ErrNotFound
		}
		if m.OffHost.Pushed() || expect != nil {
			// A run this daemon does not know is taken in only with the
			// key its record is under: the public section says what the
			// record is, and adopting it needs the run it carries.
			full, err := m.latestRecordAs(ctx, id, legacyRun)
			if err != nil {
				if errors.Is(err, ErrRemoteNeedKey) {
					return reconciledRecord{}, err
				}
				if errors.Is(err, ErrNotFound) {
					return reconciledRecord{}, ErrNotFound
				}
				return reconciledRecord{}, fmt.Errorf("%w: %w", ErrRemoteUnavailable, err)
			}
			if expect != nil {
				if err := checkRecordExpect(full, expect, takeover, expectTenant); err != nil {
					return reconciledRecord{}, err
				}
			}
			latest = full
		}
		if err := m.adoptUnknown(ctx, latest, takeover); err != nil {
			return reconciledRecord{}, err
		}
		return recordInfoOf(latest), nil
	}
	// carried is the record with its payload, for a branch that takes the
	// run's state from it; its error is one to return as it is.
	carried := func() (RemoteRecord, error) {
		if (!m.OffHost.Pushed() && legacyRun == "") || latest.State == RecordDestroyed {
			return latest, nil
		}
		return m.latestRecordAs(ctx, id, legacyRun)
	}
	superseded := local.Remote != nil && local.Remote.State == RemoteSuperseded
	// A superseded copy whose record turns out to be this daemon's own,
	// at the generation it knows, was never taken over: see below.
	recovers := superseded && !missing && latest.Mine && latest.State != RecordDestroyed && latest.Generation == local.remoteGen
	if m.access != nil && unconfirmedPublishLocked(local) && !missing && latest.Mine && latest.State == RecordStopped && latest.Snapshot == local.snapshot {
		// A publish of this daemon's whose record landed unconfirmed
		// (the answer lost, or the daemon died before noting it): take
		// its generation, and write the run's access state there if it
		// moved on since — a revoke or port change answered meanwhile
		// must be in the record before another daemon adopts it.
		if local.exclusive || local.removing {
			m.mu.Unlock()
			return reconciledRecord{}, ErrBusy
		}
		local.exclusive = true
		m.mu.Unlock()
		err := m.writeAccessHeld(ctx, id)
		m.mu.Lock()
		if live, ok := m.runs[id]; ok {
			live.exclusive = false
		}
		m.mu.Unlock()
		if err != nil {
			m.log.Error("a stopped run's unconfirmed first record could not be brought in step with its access state", "id", id, "error", err)
		}
		if expect != nil {
			full, err := carried()
			if err != nil {
				if errors.Is(err, ErrRemoteNeedKey) {
					return reconciledRecord{}, err
				}
				return reconciledRecord{}, fmt.Errorf("%w: %w", ErrRemoteUnavailable, err)
			}
			if err := checkRecordExpect(full, expect, takeover, expectTenant); err != nil {
				return reconciledRecord{}, err
			}
			return recordInfoOf(full), nil
		}
		return reconciledRecord{}, nil
	}
	if local.remoteGen == 0 || (!missing && latest.Generation == local.remoteGen && !recovers) {
		// Never published, or in step. When the caller passed expect, still
		// verify the remote record against expect and authenticate its sealed
		// section (so a forged/stale local view cannot bypass expect).
		localGen := local.remoteGen
		m.mu.Unlock()
		if expect != nil {
			if missing {
				if expect.Generation > 0 {
					return reconciledRecord{}, fmt.Errorf("%w: run %s has no record in remote storage, expected generation %d", ErrRemoteConflict, id, expect.Generation)
				}
				return reconciledRecord{}, nil
			}
			if localGen > 0 || expect.Generation > 0 {
				full, err := carried()
				if err != nil {
					if errors.Is(err, ErrRemoteNeedKey) {
						return reconciledRecord{}, err
					}
					return reconciledRecord{}, fmt.Errorf("%w: %w", ErrRemoteUnavailable, err)
				}
				if err := checkRecordExpect(full, expect, takeover, expectTenant); err != nil {
					return reconciledRecord{}, err
				}
				return recordInfoOf(full), nil
			}
		}
		return reconciledRecord{}, nil
	}
	if local.State == StateRunning {
		changed := true
		switch {
		case missing, latest.Generation < local.remoteGen:
			// The record this daemon wrote is not there (any more). The
			// run's next stop writes it again from where the bucket is.
			actual := uint64(0)
			if !missing {
				actual = latest.Generation
			}
			local.remoteGen, local.remoteHeld = actual, false
			if superseded {
				// Taken over, and the takeover's records are gone (lost
				// objects, a wrong or restored bucket). That is not the
				// run coming back to this copy: it stays superseded,
				// taking no access streams, whose state the new holder
				// may have revoked or unpublished. Only its own newest
				// record (recovers) undoes the mark.
				m.log.Error("a running run taken over by another daemon no longer finds that daemon's record; it stays superseded", "id", id, "remote", actual)
				changed = true
				break
			}
			m.log.Error("remote storage no longer has the record this daemon wrote for a running run; its next stop writes one again", "id", id, "known", local.remoteGen, "remote", actual)
		case recovers:
			local.remoteHeld = latest.State == RecordRunning || latest.State == RecordForked
			local.Remote = nil
			m.log.Warn("a running run marked as taken over holds its own newest record; it is this daemon's again", "id", id, "generation", latest.Generation)
		case !latest.Mine && !superseded:
			// Taken over while it runs here. It keeps running: killing
			// it would lose what only it has. Its next stop stays local.
			setRemoteLocked(local, RemoteState{State: RemoteSuperseded, Local: true,
				Error: fmt.Sprintf("daemon %s took the run over at generation %d", latest.Owner, latest.Generation)})
			m.log.Error("a running run was taken over by another daemon; it keeps running here, and its state can only be forked; its access streams are closed and no more are admitted", "id", id, "by", latest.Owner)
			defer m.closeAccessRun(id, "superseded")
		default:
			changed = false
		}
		m.mu.Unlock()
		if changed {
			m.persist()
		}
		return reconciledRecord{}, nil
	}
	if local.exclusive || local.removing {
		m.mu.Unlock()
		return reconciledRecord{}, ErrBusy
	}
	local.exclusive = true
	view := *local
	m.mu.Unlock()
	release := func() {
		m.mu.Lock()
		if live, ok := m.runs[id]; ok {
			live.exclusive = false
		}
		m.mu.Unlock()
	}
	defer release()

	durable := view.Remote != nil && view.Remote.State == RemoteDurable
	hasLocal := view.Remote == nil || view.Remote.Local
	// follow: this daemon may go by the record alone, because it holds
	// nothing the record does not have — its view was durable, or the
	// pool itself says there is no copy of the view's snapshot here (a
	// run adopted from another daemon and since found not whole, say).
	// Marking such a view superseded would keep nothing, and would only
	// stop the run from ever being resumed here.
	follow := durable
	if !follow && !missing && view.Remote != nil && !view.Remote.Local {
		if has, err := m.OffHost.HasLocal(ctx, view.snapshot); err == nil && !has {
			follow = true
		}
	}
	supersede := func(reason string) {
		m.evictPaused(ctx, id)
		supersedeLocal := true
		if m.custody() != nil {
			supersedeLocal = hasLocal
		}
		m.mu.Lock()
		if live, ok := m.runs[id]; ok && (live.Remote == nil || live.Remote.State != RemoteSuperseded) {
			setRemoteLocked(live, RemoteState{State: RemoteSuperseded, Local: supersedeLocal, Error: reason})
		}
		m.mu.Unlock()
		m.persist()
		m.log.Error("a stopped run that was not durable yet moved on in remote storage; this copy is kept and can only be forked or deleted", "id", id, "reason", reason)
	}
	// keepLocal is true in pushed mode whenever this host holds a local
	// snapshot copy or a cached hold key for id: public-only remote records
	// (authenticated by FMK alone) must fence without erasing either.
	keepLocal := false
	if m.OffHost.Pushed() {
		keepLocal = hasLocal
		if !keepLocal {
			if custody := m.custody(); custody != nil {
				present, damaged := custody.HoldKeyStatus(id)
				keepLocal = present || damaged
			}
		}
	}
	// republish: this daemon's copy is the run, and remote storage does
	// not say so (any more). Nothing is deleted; the upkeep uploads and
	// writes the record again from the generation the bucket is at.
	republish := func(generation uint64, reason string, damage *RemoteDamage) {
		m.mu.Lock()
		if live, ok := m.runs[id]; ok {
			live.remoteGen, live.remoteHeld = generation, false
			name := ""
			if live.Remote != nil {
				name = live.Remote.Snapshot
			}
			setRemoteLocked(live, RemoteState{State: RemoteFailed, Snapshot: name, Local: hasLocal, Error: reason, Damage: damage})
		}
		m.mu.Unlock()
		m.persist()
		m.log.Error("a stopped run's record in remote storage is not the one this daemon wrote; the run is kept and published again", "id", id, "reason", reason, "local", hasLocal)
	}
	switch {
	case missing:
		if expect != nil && expect.Generation > 0 {
			return reconciledRecord{}, fmt.Errorf("%w: run %s has no record in remote storage, expected generation %d", ErrRemoteConflict, id, expect.Generation)
		}
		republish(0, "the run's record is gone from remote storage", nil)
		return reconciledRecord{}, nil
	case latest.State == RecordDestroyed:
		if keepLocal {
			// Key custody, pushed mode (§3, adversarial test #10): a destroyed
			// record's public section is authenticated by FMK alone. Fence
			// (mark superseded so this copy is neither resumed nor uploaded)
			// and erase NOTHING — neither the local snapshot copy nor the
			// cached hold key. Only explicit DELETE /v1/runs/{id} or local
			// stopped retention expiry erases them.
			if latest.Mine {
				supersede("this daemon's own record says the run was destroyed")
			} else {
				supersede("the run was destroyed in remote storage; local copy and key kept until deleted here")
			}
			if expect != nil {
				return reconciledRecord{}, fmt.Errorf("%w: run %s was destroyed at generation %d", ErrRemoteConflict, id, latest.Generation)
			}
			return reconciledRecord{}, nil
		}
		if !follow {
			if latest.Mine {
				supersede("this daemon's own record says the run was destroyed")
			} else {
				supersede("the run was destroyed on another daemon")
			}
			return reconciledRecord{}, nil
		}
		m.forgetHeld(id)
		m.log.Info("run was destroyed in remote storage; dropped here", "id", id, "by", latest.Owner)
		return reconciledRecord{}, ErrNotFound
	case latest.Generation < view.remoteGen:
		if expect != nil {
			return reconciledRecord{}, fmt.Errorf("%w: run %s record is at generation %d, behind local %d (expected %d)", ErrRemoteConflict, id, latest.Generation, view.remoteGen, expect.Generation)
		}
		republish(latest.Generation, fmt.Sprintf("remote storage has generation %d of the run's record, and this daemon knows %d", latest.Generation, view.remoteGen), nil)
		return reconciledRecord{}, nil
	case latest.State == RecordStopped && latest.Snapshot == view.snapshot && (latest.Mine || !durable):
		// A stop of ours that was written and never acknowledged; or the
		// very stop this daemon holds, written again by another daemon
		// while this one's view was not durable: it repaired the run
		// after a scrub, or gave it back after a resume that failed on
		// the snapshot not being whole. Neither is the run moving on
		// without this copy — the record names it — and calling that a
		// takeover would retire the one copy a repair can come from. The
		// record is there; whether the snapshot is, is asked like
		// anywhere else before the word "durable" is used.
		if err := m.OffHost.Verify(ctx, view.snapshot); errors.Is(err, ErrRemoteIncomplete) {
			republish(latest.Generation, err.Error(), damageOf(err))
			return reconciledRecord{}, nil
		} else if err != nil {
			return reconciledRecord{}, fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
		}
		// The record's access state is taken by the one rule below: that
		// takes the payload.
		if full, err := carried(); err != nil {
			return reconciledRecord{}, err
		} else {
			latest = full
		}
		if expect != nil {
			if err := checkRecordExpect(latest, expect, takeover, expectTenant); err != nil {
				return reconciledRecord{}, err
			}
		}
		at := latest.WrittenAt
		m.mu.Lock()
		live := m.runs[id]
		live.remoteGen, live.remoteHeld, live.remoteKey = latest.Generation, false, latest.Key
		if latest.KID != "" {
			live.remoteKID = latest.KID
			live.remoteLegacy = false
		}
		// The record may be ahead of this daemon's view in its access
		// fields: another daemon's revoke rewrites them into a stopped
		// record this one still holds. Take them, or grants retired over
		// there keep working here — and this daemon's next stop would
		// write the old ones back.
		ahead := false
		if record, ok := recordAccessOf(latest.Payload); ok && m.access != nil {
			ahead = m.reconcileAccessFromRecordLocked(live, record, true)
		}
		setRemoteLocked(live, RemoteState{State: RemoteDurable, Snapshot: latest.SnapshotID, Local: hasLocal, DurableAt: &at})
		released := live.base
		live.base = ""
		m.mu.Unlock()
		m.releaseImages([]string{released})
		m.persist()
		if ahead {
			m.writeLocalEpoch(ctx, id)
		}
		return recordInfoOf(latest), nil
	case latest.Mine:
		// This daemon wrote the newest record and the run is stopped
		// here: a resume of ours that claimed the run and never booted
		// it (the daemon died in between), or a record the registry lost
		// track of. Nobody else moved the run; say so there, at the next
		// publish. The record is newer than what the registry knows
		// (a registry that lagged, or was restored), so its access state
		// is taken by the one rule: else the next write of this daemon's
		// access state treats the registry's as the newer and writes it
		// over the record (a port made private there, public again).
		if full, err := carried(); err != nil {
			return reconciledRecord{}, err
		} else {
			latest = full
		}
		if expect != nil {
			if err := checkRecordExpect(latest, expect, takeover, expectTenant); err != nil {
				return reconciledRecord{}, err
			}
		}
		m.mu.Lock()
		live := m.runs[id]
		live.remoteGen = latest.Generation
		live.remoteHeld = latest.State == RecordRunning || latest.State == RecordForked
		ahead := false
		if record, ok := recordAccessOf(latest.Payload); ok && m.access != nil {
			ahead = m.reconcileAccessFromRecordLocked(live, record, true)
		}
		var damage *RemoteDamage
		if live.Remote != nil {
			damage = live.Remote.Damage
		}
		setRemoteLocked(live, RemoteState{State: RemotePending, Local: hasLocal, Damage: damage})
		m.mu.Unlock()
		m.persist()
		if ahead {
			m.writeLocalEpoch(ctx, id)
		}
		return recordInfoOf(latest), nil
	case latest.State == RecordStopped:
		// Resumed and stopped again somewhere else: the remote record
		// is the run now.
		if !follow && expect == nil {
			supersede(fmt.Sprintf("daemon %s stopped the run at generation %d", latest.Owner, latest.Generation))
			return reconciledRecord{}, nil
		}
		full, err := carried()
		if err != nil {
			if errors.Is(err, ErrRemoteNeedKey) && keepLocal && expect == nil {
				// Sync saw a newer stopped record under another host's key:
				// fence locally without erasing local copy or cached hold key.
				supersede(fmt.Sprintf("daemon %s stopped the run at generation %d", latest.Owner, latest.Generation))
			}
			return reconciledRecord{}, err
		}
		latest = full
		if expect != nil {
			if err := checkRecordExpect(latest, expect, takeover, expectTenant); err != nil {
				return reconciledRecord{}, err
			}
		}
		adopted, err := m.adopt(ctx, latest, false)
		if err != nil {
			return reconciledRecord{}, err
		}
		if m.replaceHeld(id, adopted) {
			m.writeLocalEpoch(ctx, id)
		}
		return recordInfoOf(latest), nil
	case latest.State == RecordRunning && takeover:
		if !follow && expect == nil {
			return reconciledRecord{}, fmt.Errorf("%w: this daemon has a copy of run %s that was never made durable; fork or delete it before taking the run over", ErrRemoteConflict, id)
		}
		if full, err := carried(); err != nil {
			return reconciledRecord{}, err
		} else {
			latest = full
		}
		if expect != nil {
			if err := checkRecordExpect(latest, expect, takeover, expectTenant); err != nil {
				return reconciledRecord{}, err
			}
		}
		var adopted *Run
		if m.OffHost.Pushed() {
			// In pushed mode, adopt as unheld so ResumeWith restores the
			// snapshot (428-safe) and claims under the new keys.hold.
			if latest.Snapshot == "" {
				return reconciledRecord{}, fmt.Errorf("%w: run %s has no stop to take it over from", ErrRemoteConflict, latest.Run)
			}
			adopted, err = m.adopt(ctx, latest, false)
		} else {
			adopted, err = m.takeover(ctx, latest)
		}
		if err != nil {
			return reconciledRecord{}, err
		}
		if m.replaceHeld(id, adopted) {
			m.writeLocalEpoch(ctx, id)
		}
		return recordInfoOf(latest), nil
	default:
		// Running on another daemon.
		if keepLocal {
			// Key custody, pushed mode (§3, adversarial test #10): a running
			// record's public section is authenticated by FMK alone. Fence
			// (superseded) and keep local copy + cached hold key intact.
			m.keepAccessFloorHeld(id)
			supersede(fmt.Sprintf("daemon %s holds the run at generation %d", latest.Owner, latest.Generation))
			return reconciledRecord{}, fmt.Errorf("%w: run %s is %s on daemon %s", ErrRemoteConflict, id, latest.State, latest.Owner)
		}
		if !follow {
			supersede(fmt.Sprintf("daemon %s holds the run at generation %d", latest.Owner, latest.Generation))
			return reconciledRecord{}, nil
		}
		if full, err := carried(); err == nil {
			m.keepAccessFloor(id, full.Payload)
		} else if !errors.Is(err, ErrRemoteNeedKey) {
			return reconciledRecord{}, fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
		} else {
			// The record is other than this copy's, and that is all this
			// host needs to let the run go; its access state cannot be
			// read without the key, so this daemon's epoch is the floor.
			m.keepAccessFloorHeld(id)
		}
		m.forgetHeld(id)
		m.log.Info("run was resumed on another daemon; dropped here", "id", id, "by", latest.Owner)
		return reconciledRecord{}, fmt.Errorf("%w: run %s is %s on daemon %s", ErrRemoteConflict, id, latest.State, latest.Owner)
	}
}

// remoteLatest is a run's newest record as far as a reconcile decides on
// it before taking the run's state from the record, and as far as anything
// that only asks its generation or its state: with key custody in pushed
// mode the public section alone, which never needs a hold key this host
// may lack; otherwise the whole record.
func (m *Manager) remoteLatest(ctx context.Context, id string) (RemoteRecord, error) {
	return m.remoteLatestAs(ctx, id, "")
}

func (m *Manager) remoteLatestAs(ctx context.Context, id, legacyRun string) (RemoteRecord, error) {
	if m.OffHost.Pushed() {
		if custody := m.custody(); custody != nil && legacyRun != "" {
			return custody.LatestPublicAs(ctx, id, legacyRun)
		}
		return m.OffHost.LatestPublic(ctx, id)
	}
	return m.latestRecordAs(ctx, id, legacyRun)
}

func (m *Manager) latestRecordAs(ctx context.Context, id, legacyRun string) (RemoteRecord, error) {
	if custody := m.custody(); custody != nil && legacyRun != "" {
		return custody.LatestAs(ctx, id, legacyRun)
	}
	return m.OffHost.Latest(ctx, id)
}

// replaceHeld swaps a stopped run's record for a newer view of it and
// lets go of the local copies only the old view held. The caller holds
// the run's exclusivity, which the new record keeps until released.
//
// The access epoch never goes down by it: a revoke made here whose write
// to the record failed (or that raced the adopt, which reads the record
// outside the lock) is kept, so the newer view takes max(local, record).
// The ports are the record's, the newer configuration by generation: a
// port change here that did not reach the record was answered with an
// error. It reports whether the local epoch was ahead of the record's,
// which the caller then writes through (writeLocalEpoch).
func (m *Manager) replaceHeld(id string, adopted *Run) (ahead bool) {
	m.evictPaused(context.Background(), id)
	m.mu.Lock()
	old := m.runs[id]
	adopted.exclusive = old.exclusive
	adopted.leftover = old.leftover
	if m.access != nil {
		ahead = m.reconcileAccessFromRecordLocked(old, recordAccess{Epoch: adopted.accessEpoch, Ports: adopted.accessPorts}, true)
		if ahead {
			m.log.Warn("a run's newer remote record is behind this daemon's access state (an older epoch, or ports changed here); keeping the higher epoch and the ports failing closed", "id", id, "local", old.accessEpoch, "record", adopted.accessEpoch)
		}
		adopted.accessEpoch, adopted.accessPorts, adopted.accessDirty = old.accessEpoch, old.accessPorts, old.accessDirty
	}
	released, memory := []string{old.snapshot, old.base}, old.memory
	m.registerRunLocked(adopted)
	m.mu.Unlock()
	m.releaseImages(released)
	// The new view is of another stop: the old one's image is paired
	// with a snapshot the run no longer holds.
	m.releaseMemory(memory)
	m.persist()
	return ahead
}

// recordAccess is the access state a remote record carries.
type recordAccess struct {
	Epoch int64
	Ports []PortSpec
}

// recordAccessOf reads it from a record's payload; ok is false when the
// payload carries no access state (a record written with access off, or
// by a daemon that did not know the fields).
func recordAccessOf(payload []byte) (recordAccess, bool) {
	var stored stateRun
	if json.Unmarshal(payload, &stored) != nil || stored.AccessEpoch == 0 {
		return recordAccess{}, false
	}
	return recordAccess{Epoch: stored.AccessEpoch, Ports: stored.AccessPorts}, true
}

// reconcileAccessFromRecordLocked is THE rule for taking a remote
// record's access state into a run this daemon holds. Every path that
// reads a record and accepts it goes through it (adopt and takeover via
// replaceHeld, adoptUnknown, the "stop written again" and "this
// daemon's own newer record" reconcile branches, a publish that accepts another daemon's write of the same stop, and
// writeAccessHeld for the record it is about to write after):
//
//   - epoch = max(this daemon's, the record's, this daemon's floor for
//     the run). The epoch never goes down, whichever side is ahead, and
//     whichever the clocks say. A floor applied here is spent: the run
//     carries it now.
//   - ports: when the record is NEWER than this daemon's view of the run
//     (another daemon wrote it, or it is a write of this daemon's own
//     that it never saw confirmed and has changed the run since), the
//     record's ports, unless this daemon changed its ports since it last
//     wrote or took a record (accessDirty) — then mergePorts(local,
//     record): public only where both say so. When the record is the
//     one this daemon last knew (in step), this daemon's ports: they are
//     the newer.
//   - It reports whether the record is behind the result (a lower epoch,
//     or other ports): the caller writes the result back.
//
// The one place a record's access state is taken without it is adopt,
// which builds a run from a record; its callers then apply this rule
// against what this daemon held (replaceHeld, adoptUnknown). Caller
// holds mu.
func (m *Manager) reconcileAccessFromRecordLocked(live *Run, record recordAccess, newer bool) (writeBack bool) {
	epoch := max(live.accessEpoch, record.Epoch)
	if floor, ok := m.accessFloors[live.ID]; ok {
		epoch = max(epoch, floor)
		delete(m.accessFloors, live.ID)
	}
	live.accessEpoch = epoch
	if newer {
		if live.accessDirty {
			live.accessPorts = mergePorts(live.accessPorts, record.Ports)
		} else {
			live.accessPorts = slices.Clone(record.Ports)
		}
	}
	if len(live.accessPorts) == 0 {
		live.accessPorts = nil
	}
	same := slices.Equal(live.accessPorts, record.Ports)
	if same {
		live.accessDirty = false
	}
	return epoch > record.Epoch || !same
}

// writeLocalEpoch writes a run's access state, found ahead of its newer
// record's during a reconcile (a higher epoch, or ports merged failing
// closed), into that record: the change that made it failed to, and
// until it is there a resume on another daemon goes by the record. The
// caller holds the run's exclusivity. Best effort: the next revoke, port
// change or resume here writes it too.
func (m *Manager) writeLocalEpoch(ctx context.Context, id string) {
	if err := m.writeAccessHeld(ctx, id); err != nil {
		m.log.Error("a run's access epoch, ahead of its record's, is still not in remote storage; a resume on another daemon goes by the record's", "id", id, "error", err)
	}
}

// takeover claims a run another daemon holds as running, and returns it
// as it was at its last stop: stopped here, held by this daemon.
func (m *Manager) takeover(ctx context.Context, latest RemoteRecord) (*Run, error) {
	if latest.Snapshot == "" {
		return nil, fmt.Errorf("%w: run %s has no stop to take it over from", ErrRemoteConflict, latest.Run)
	}
	claim := latest
	claim.Generation = latest.Generation + 1
	claim.State = RecordRunning
	key, err := m.OffHost.Advance(ctx, claim)
	if err != nil {
		return nil, remoteErr(err)
	}
	claim.Key = key
	m.log.Warn("run taken over from another daemon at its last stop", "id", latest.Run, "from", latest.Owner, "generation", claim.Generation)
	return m.adopt(ctx, claim, true)
}

// remoteErr sorts a failure to change a run's record: a conflict or
// missing pushed key stays what it is, anything else is storage being
// unavailable.
func remoteErr(err error) error {
	if err == nil || errors.Is(err, ErrRemoteConflict) || errors.Is(err, ErrRemoteNeedKey) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
}

// adoptUnknown handles a remote record of a run this daemon has no
// record of.
func (m *Manager) adoptUnknown(ctx context.Context, latest RemoteRecord, takeover bool) error {
	var adopted *Run
	var err error
	switch {
	case latest.State == RecordDestroyed:
		m.pruneAccessFloor(latest.Run)
		return ErrNotFound
	case latest.State == RecordStopped:
		adopted, err = m.adopt(ctx, latest, false)
	case latest.State == RecordRunning && latest.Mine:
		// This daemon was running it and no longer is: it did not
		// survive a restart. Its last stop did, and the run comes back
		// as that.
		adopted, err = m.adopt(ctx, latest, true)
		if err == nil {
			m.log.Warn("a run this daemon was running did not survive its restart; it is back as it was at its last stop", "id", latest.Run)
		}
	case latest.State == RecordForked && latest.Mine:
		// A fork that never stopped has nothing of its own to come back
		// as. Its record only kept its parent's snapshot alive.
		m.mu.Lock()
		m.tombstones[latest.Run] = latest.Generation + 1
		if latest.Tenant != "" {
			m.tombstoneTenants[latest.Run] = latest.Tenant
		}
		m.mu.Unlock()
		m.persist()
		m.flushTombstones(ctx)
		return ErrNotFound
	case latest.State == RecordRunning && takeover:
		if m.OffHost.Pushed() {
			// In pushed mode, adopt as unheld so ResumeWith restores the
			// snapshot (428-safe) and claims under the new keys.hold.
			if latest.Snapshot == "" {
				return fmt.Errorf("%w: run %s has no stop to take it over from", ErrRemoteConflict, latest.Run)
			}
			adopted, err = m.adopt(ctx, latest, false)
		} else {
			adopted, err = m.takeover(ctx, latest)
		}
	default:
		return fmt.Errorf("%w: run %s is %s on daemon %s", ErrRemoteConflict, latest.Run, latest.State, latest.Owner)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	floorAhead := false
	if _, exists := m.runs[latest.Run]; !exists {
		if m.access != nil {
			// The adopted run is the record's: only this daemon's floor
			// can be ahead of it.
			floorAhead = m.reconcileAccessFromRecordLocked(adopted, recordAccess{Epoch: adopted.accessEpoch, Ports: adopted.accessPorts}, false)
		}
		m.registerRunLocked(adopted)
	}
	m.mu.Unlock()
	m.persist()
	if floorAhead {
		if err := m.writeAccessThrough(ctx, latest.Run); err != nil {
			m.log.Error("a run's access epoch floor, above its record's, is not in remote storage yet", "id", latest.Run, "error", err)
		}
	}
	m.log.Info("run adopted from remote storage", "id", latest.Run, "generation", adopted.remoteGen, "writtenBy", latest.Owner, "local", adopted.Remote.Local)
	return nil
}

// refreshRemote looks a run up in remote storage before something acts
// on it by ID: a run this daemon has never heard of is adopted, and one
// it knows is checked against its newest record. strict makes storage
// that cannot be reached an error; without it a run this daemon knows is
// acted on as it knows it.
func (m *Manager) refreshRemote(ctx context.Context, id string, takeover, strict bool) error {
	_, err := m.refreshRemoteWithExpect(ctx, id, takeover, strict, nil, "")
	return err
}

func (m *Manager) refreshRemoteWithExpect(ctx context.Context, id string, takeover, strict bool, expect *RemoteExpect, expectTenant string) (reconciledRecord, error) {
	if m.OffHost == nil || !validULID(id) {
		return reconciledRecord{}, nil
	}
	m.mu.Lock()
	local, known := m.runs[id]
	// With access on, a stopped run whose first publish is unconfirmed
	// is looked up too (reconcileRun takes its record's generation).
	published := known && (local.remoteGen > 0 || (m.access != nil && unconfirmedPublishLocked(local)))
	m.mu.Unlock()
	if known && !published {
		return reconciledRecord{}, nil
	}
	info, err := m.reconcileRunAs(ctx, id, takeover, expect, expectTenant)
	switch {
	case err == nil:
		return info, nil
	case errors.Is(err, ErrBusy):
		if expect != nil {
			return reconciledRecord{}, err
		}
		return reconciledRecord{}, nil
	case errors.Is(err, ErrNotFound):
		// Whatever comes next finds no such run and says so.
		return reconciledRecord{}, nil
	case errors.Is(err, ErrRemoteUnavailable) && known && !strict:
		return reconciledRecord{}, nil
	}
	return reconciledRecord{}, err
}

// claimHeld makes this daemon the one that runs a stopped run, in remote
// storage, before it boots it. The caller holds the run's exclusivity
// and has just reconciled it. When custody is on, pin authenticates the
// resumed-from stop snapshot (its kid and verified stream hash) inside the
// running record's sealed payload so a later takeover cannot be fed a forged
// snapshot under an older hold key. forceAdvance advances the running record
// even when remoteHeld is already true (e.g., pushed-mode retry under a new
// hold key).
func (m *Manager) claimHeld(ctx context.Context, current *Run, pin SnapshotPin, forceAdvance bool) error {
	if current.Remote != nil && current.Remote.State == RemoteSuperseded {
		return fmt.Errorf("%w: run %s was taken over by another daemon; this copy can be forked or deleted, not resumed", ErrRemoteConflict, current.ID)
	}
	if current.remoteGen == 0 {
		// Never published.
		return nil
	}
	if current.remoteHeld && !forceAdvance {
		// Already this daemon's under the same key: ensure live carries the
		// verified pin so any subsequent running-record write (e.g. access)
		// preserves it.
		if pin.KID != "" || pin.StreamSHA256 != "" {
			m.mu.Lock()
			if live, ok := m.runs[current.ID]; ok {
				live.remotePinKID, live.remotePinSHA256 = pin.KID, pin.StreamSHA256
			}
			m.mu.Unlock()
		}
		return nil
	}
	// The claim writes this daemon's access state without reading the
	// record's: the caller has just reconciled the run, so the record is
	// the one this daemon knows, and every way a record this daemon knows
	// got there took its access state by reconcileAccessFromRecordLocked
	// (or was written from this daemon's own). The epoch written is never
	// below the record's.
	m.mu.Lock()
	liveBefore := m.runs[current.ID]
	prevPinKID, prevPinSHA := liveBefore.remotePinKID, liveBefore.remotePinSHA256
	liveBefore.remotePinKID, liveBefore.remotePinSHA256 = pin.KID, pin.StreamSHA256
	payload := m.remotePayloadLocked(liveBefore)
	ports := slices.Clone(liveBefore.accessPorts)
	tenant := liveBefore.tenant
	memSnapID := ""
	if liveBefore.remoteMemory != nil {
		memSnapID = liveBefore.remoteMemory.ID
	}
	m.mu.Unlock()
	key, err := m.OffHost.Advance(ctx, RemoteRecord{Run: current.ID, Generation: current.remoteGen + 1, State: RecordRunning,
		Snapshot: current.snapshot, MemorySnapshot: memSnapID, Payload: payload, Key: current.remoteKey, Tenant: tenant})
	if err != nil {
		m.mu.Lock()
		if live, ok := m.runs[current.ID]; ok {
			live.remotePinKID, live.remotePinSHA256 = prevPinKID, prevPinSHA
		}
		m.mu.Unlock()
		return remoteErr(err)
	}
	m.mu.Lock()
	live := m.runs[current.ID]
	recordCarriesPortsLocked(live, ports)
	live.remoteGen = current.remoteGen + 1
	live.remoteHeld = true
	live.remoteKey = key
	if kid := kidFromWrapped(key); kid != "" {
		live.remoteKID = kid
		live.remoteLegacy = false
	}
	if live.Remote != nil {
		state := *live.Remote
		state.Generation = live.remoteGen
		live.Remote = &state
	}
	m.mu.Unlock()
	m.persist()
	return nil
}

// recordCarriesPortsLocked notes that a record this daemon just wrote
// carries ports: if they are still the run's, the run's ports are no
// longer changed only here (accessDirty), and a newer record from
// another daemon replaces them instead of being merged with them.
// Caller holds mu.
func recordCarriesPortsLocked(live *Run, ports []PortSpec) {
	if live != nil && slices.Equal(live.accessPorts, ports) {
		live.accessDirty = false
	}
}

// unclaimHeld gives a run back after a resume that claimed it failed to
// boot it: its record goes back to "stopped". If that cannot be written
// now the run is pending and it is written later; until then this daemon
// still holds the run, and a resume here needs no claim.
func (m *Manager) unclaimHeld(ctx context.Context, id string) {
	m.mu.Lock()
	live, ok := m.runs[id]
	if !ok || !live.remoteHeld {
		m.mu.Unlock()
		return
	}
	local := live.Remote == nil || live.Remote.Local
	uploaded := live.Remote != nil && live.Remote.State == RemoteDurable
	name := ""
	if live.Remote != nil {
		name = live.Remote.Snapshot
	}
	snapshot, key, generation, tenant := live.snapshot, live.remoteKey, live.remoteGen, live.tenant
	memSnapID := ""
	if live.remoteMemory != nil {
		memSnapID = live.remoteMemory.ID
	}
	live.remotePinKID, live.remotePinSHA256 = "", ""
	payload := m.remotePayloadLocked(live)
	ports := slices.Clone(live.accessPorts)
	var damage *RemoteDamage
	if live.Remote != nil {
		damage = live.Remote.Damage
	}
	setRemoteLocked(live, RemoteState{State: RemotePending, Local: local, Damage: damage})
	m.mu.Unlock()
	if !uploaded {
		// The resume's own context is what just ran out (or whose caller
		// hung up) — the very reason the boot failed. Publishing under it
		// would be dead on arrival, so detach, exactly as the give-back
		// below does.
		attempt, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.publishTimeout())
		defer cancel()
		_ = m.publishHeld(attempt, id)
		return
	}
	// The snapshot is where it was before the claim: only the record
	// has to go back. Under its own deadline: the resume's may be what
	// just ran out.
	attempt, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	key, err := m.OffHost.Advance(attempt, RemoteRecord{Run: id, Generation: generation + 1, State: RecordStopped, Snapshot: snapshot, MemorySnapshot: memSnapID, Payload: payload, Key: key, Tenant: tenant})
	if err != nil {
		m.persist()
		m.log.Error("a run claimed for a resume that failed was not given back in remote storage; retrying", "id", id, "error", err)
		return
	}
	// "Durable" was true before the claim. The resume that just failed
	// may have failed on exactly that no longer being so (a chunk gone):
	// it is asked before it is said again.
	state := RemoteState{State: RemoteDurable, Snapshot: name, Local: local, MemorySnapshot: memSnapID}
	verifyErr := m.OffHost.Verify(attempt, snapshot)
	switch {
	case verifyErr != nil && !errors.Is(verifyErr, ErrRemoteIncomplete):
		// Not asked, so not known: pending, and the upkeep publishes it
		// (which verifies) when storage answers again.
		state = RemoteState{State: RemotePending, Snapshot: name, Local: local, Error: verifyErr.Error()}
		m.log.Warn("a run given back after a failed resume could not be checked in remote storage; it is not reported durable until it is", "id", id, "error", verifyErr)
	case verifyErr != nil:
		state = RemoteState{State: RemoteFailed, Snapshot: name, Local: local, Error: verifyErr.Error(), Damage: damageOf(verifyErr)}
		if local {
			m.log.Error("a stopped run reported durable is not whole in remote storage; it is no longer reported durable and is uploaded again from this host's copy", "id", id, "image", snapshot, "reason", verifyErr.Error())
		} else {
			m.log.Error("STOPPED RUN AT RISK: reported durable, not whole in remote storage, and this host has no copy; it is no longer reported durable", "id", id, "image", snapshot, "reason", verifyErr.Error())
		}
	default:
		now := m.now()
		state.DurableAt = &now
	}
	m.mu.Lock()
	if live, ok := m.runs[id]; ok {
		live.remoteGen, live.remoteHeld, live.remoteKey = generation+1, false, key
		recordCarriesPortsLocked(live, ports)
		setRemoteLocked(live, state)
	}
	m.mu.Unlock()
	m.persist()
}

// remoteGone records that a run this daemon held in remote storage was
// destroyed here, and tries to say so there. Until that is written the
// run is remembered as destroyed, so that it is not taken for a run that
// was lost and brought back.
func (m *Manager) remoteGone(ctx context.Context, gone *Run) {
	if !m.noteRemoteGone(gone) {
		return
	}
	attempt, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	m.flushTombstones(attempt)
}

// noteRemoteGone writes down, in the registry file, that a run with a
// record in remote storage is being destroyed here. False when the run
// has no record this daemon could change.
func (m *Manager) noteRemoteGone(gone *Run) bool {
	if m.OffHost == nil || (gone.remoteGen == 0 && !gone.firstRecordTried) || (gone.Remote != nil && gone.Remote.State == RemoteSuperseded) {
		return false
	}
	m.mu.Lock()
	m.tombstones[gone.ID] = gone.remoteGen + 1
	if gone.tenant != "" {
		m.tombstoneTenants[gone.ID] = gone.tenant
	}
	m.mu.Unlock()
	m.persist()
	return true
}

// flushTombstones writes the "destroyed" records still owed. A run that
// is still in the registry is still being removed, and is left for the
// round after it is gone.
func (m *Manager) flushTombstones(ctx context.Context) {
	m.mu.Lock()
	pending := make(map[string]uint64, len(m.tombstones))
	tenants := make(map[string]string, len(m.tombstoneTenants))
	for id, generation := range m.tombstones {
		if _, removing := m.runs[id]; !removing {
			pending[id] = generation
			if t := m.tombstoneTenants[id]; t != "" {
				tenants[id] = t
			}
		}
	}
	m.mu.Unlock()
	changed := false
	for id, generation := range pending {
		_, err := m.OffHost.Advance(ctx, RemoteRecord{Run: id, Generation: generation, State: RecordDestroyed, Tenant: tenants[id]})
		if err != nil && !errors.Is(err, ErrRemoteConflict) {
			m.log.Error("remote record of a destroyed run not written; retrying", "id", id, "error", err)
			continue
		}
		if err != nil {
			// Check whether the conflict was our own newer record (e.g. a
			// checkpoint whose answer was lost before Destroy) vs another
			// daemon moving the run on.
			latest, latestErr := m.remoteLatest(ctx, id)
			if latestErr == nil && latest.Mine && latest.State != RecordDestroyed && latest.Generation >= generation {
				if _, retryErr := m.OffHost.Advance(ctx, RemoteRecord{Run: id, Generation: latest.Generation + 1, State: RecordDestroyed, Tenant: tenants[id]}); retryErr != nil && !errors.Is(retryErr, ErrRemoteConflict) {
					m.log.Error("remote record of a destroyed run not written after own generation advance; retrying", "id", id, "generation", latest.Generation+1, "error", retryErr)
					continue
				}
			} else if latestErr != nil && !errors.Is(latestErr, ErrNotFound) {
				m.log.Error("cannot confirm conflict on destroyed run; retrying", "id", id, "error", latestErr)
				continue
			} else {
				// The run moved on without us (taken over, or already
				// destroyed): it is no longer ours to destroy.
				m.log.Info("destroyed run had already changed in remote storage", "id", id, "detail", err.Error())
			}
		}
		m.mu.Lock()
		delete(m.tombstones, id)
		delete(m.tombstoneTenants, id)
		m.mu.Unlock()
		changed = true
	}
	if changed {
		m.persist()
	}
}

// SyncStats is what one SyncRemote did.
type SyncStats struct {
	// Remote is how many runs remote storage has records of; Changed how
	// many of them this daemon's view changed for.
	Remote  int `json:"remote"`
	Changed int `json:"changed"`
}

// SyncRemote brings this daemon's registry in line with remote storage:
// runs stopped on other daemons appear here as stopped runs that can be
// resumed, runs resumed or destroyed elsewhere disappear, and a run this
// daemon was running before a restart comes back as it was at its last
// stop. Runs whose newest generation this daemon already knows cost
// nothing beyond the listing.
//
// Key custody, pushed mode: a run this daemon has no record of is not
// adopted. Its payload is under a hold key this host was not given, it
// has no need of the run, and the run arrives when Cloud resumes it here.
// What the fleet's stopped runs are is still known, from their records'
// public sections alone: they are what Capacity counts as stopped
// remotely, and the listing is not gone through again for them until one
// changes. A run this daemon knows is reconciled as far as its record's
// public section goes, so a run that moved on under a newer hold key is
// still let go of here; the sync does not fail for a key it lacks.
func (m *Manager) SyncRemote(ctx context.Context) (SyncStats, error) {
	var stats SyncStats
	if m.OffHost == nil {
		return stats, fmt.Errorf("%w: this daemon has no remote storage", ErrBadRequest)
	}
	m.flushTombstones(ctx)
	remote, err := m.OffHost.Runs(ctx)
	if err != nil {
		return stats, fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
	}
	stats.Remote = len(remote)
	pushed := m.OffHost.Pushed()
	m.mu.Lock()
	known := make(map[string]uint64, len(m.runs))
	// recheck are copies marked as taken over: looked at even when in
	// step, because one whose newest record is this daemon's own was
	// not, and recovers.
	recheck := map[string]bool{}
	for id, current := range m.runs {
		known[id] = current.remoteGen
		if current.Remote != nil && current.Remote.State == RemoteSuperseded && current.remoteGen > 0 {
			recheck[id] = true
		}
	}
	seen := m.remoteSeen
	m.mu.Unlock()
	next := make(map[string]uint64, len(remote))
	// stopped are the runs remote storage has, stopped, that this daemon
	// does not know and looked at in this round (pushed mode); looked are
	// all of those it looked at, stopped or not.
	stopped, looked := map[string]bool{}, map[string]bool{}
	var firstErr error
	for id, generation := range remote {
		if !validULID(id) {
			continue
		}
		if _, held := known[id]; !held && pushed {
			if seen[id] == generation {
				// Looked at as this generation before: not again.
				next[id] = generation
				continue
			}
			record, err := m.OffHost.LatestPublic(ctx, id)
			switch {
			case errors.Is(err, ErrNotFound):
				// Gone between the listing and the read: nothing to say.
			case err != nil:
				if firstErr == nil {
					firstErr = fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
				}
				// Not looked at: the next sync looks again.
				continue
			case record.State == RecordStopped:
				stopped[id] = true
			}
			looked[id] = true
			next[id] = generation
			continue
		}
		if local, ok := known[id]; ((ok && local == generation) || (!ok && seen[id] == generation)) && !recheck[id] {
			next[id] = generation
			continue
		}
		err := m.reconcileRun(ctx, id, false)
		switch {
		case errors.Is(err, ErrRemoteUnavailable):
			if firstErr == nil {
				firstErr = err
			}
			continue
		case errors.Is(err, ErrBusy):
			continue
		case errors.Is(err, ErrRemoteNeedKey):
			// Looked at as far as this host can: the record moved on
			// under a hold key it was not given. The sync is whole all
			// the same, and the run is not marked seen: the next sync
			// looks again, and takes the record in once the key is pushed.
			m.log.Debug("a run's record in remote storage is under a hold key this host was not given; it is left as it is here until the key is pushed", "id", id)
			continue
		case err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrRemoteConflict):
			m.log.Error("remote record of a run not usable", "id", id, "error", err)
		}
		// Looked at: not looked at again until it changes.
		next[id] = generation
		stats.Changed++
	}
	for id, generation := range known {
		if _, listed := remote[id]; generation > 0 && !listed {
			// Published once, and not listed in remote storage: kept
			// and published again (reconcileRun), never dropped.
			if err := m.reconcileRun(ctx, id, false); errors.Is(err, ErrRemoteUnavailable) && firstErr == nil {
				firstErr = err
			}
			stats.Changed++
		}
	}
	m.pruneAccessFloors(ctx)
	m.mu.Lock()
	m.remoteSeen = next
	// What was looked at this round is said now; what was looked at
	// before, at the generation it still has, keeps what it was said to
	// be; what is gone, or is this daemon's run now, is not counted.
	for id := range looked {
		if m.remoteStopped == nil {
			m.remoteStopped = map[string]bool{}
		}
		if stopped[id] {
			m.remoteStopped[id] = true
		} else {
			delete(m.remoteStopped, id)
		}
	}
	for id := range m.remoteStopped {
		if _, listed := remote[id]; !listed {
			delete(m.remoteStopped, id)
		} else if _, held := known[id]; held {
			delete(m.remoteStopped, id)
		}
	}
	orphans := m.orphans
	if firstErr == nil {
		m.orphans = nil
	}
	m.mu.Unlock()
	if firstErr == nil {
		// Snapshots held by runs the last daemon life lost. Whatever a
		// run that came back as stopped needs is held again by now.
		m.releaseImages(orphans)
	}
	return stats, firstErr
}

// CollectRemote deletes from remote storage what nothing refers to.
func (m *Manager) CollectRemote(ctx context.Context) error {
	if m.OffHost == nil {
		return fmt.Errorf("%w: this daemon has no remote storage", ErrBadRequest)
	}
	return m.OffHost.Collect(ctx)
}

// RotateRemote re-wraps the bucket's keys under the current master, and
// with them the data keys this daemon's own registry holds: of the runs
// it has (a running run's is otherwise only re-wrapped by its next stop,
// which fails once the previous master is gone) and of the snapshot
// uploads it still owes. The answer says whether the previous master is
// still needed, and for what.
func (m *Manager) RotateRemote(ctx context.Context) (RotateStats, error) {
	if m.OffHost == nil {
		return RotateStats{}, fmt.Errorf("%w: this daemon has no remote storage", ErrBadRequest)
	}
	stats, err := m.OffHost.Rotate(ctx)
	if stats.PreviousKeyNeededFor == nil {
		stats.PreviousKeyNeededFor = []string{}
	}
	type held struct{ owner, key string }
	m.mu.Lock()
	runs := map[string]held{}
	for id, current := range m.runs {
		if current.remoteKey != "" {
			runs[id] = held{id, current.remoteKey}
		}
	}
	notes := map[string]held{}
	for ref, note := range m.snapshotNotes {
		if note.Key != "" && note.Run != "" {
			notes[ref] = held{note.Run, note.Key}
		}
	}
	m.mu.Unlock()
	rewrap := func(entry held) (string, bool) {
		fresh, rewrapErr := m.OffHost.Rewrap(entry.owner, entry.key)
		if rewrapErr != nil {
			stats.LocalKeysFailed++
			m.log.Error("a data key in this daemon's registry could not be re-wrapped under the current master", "run", entry.owner, "error", rewrapErr)
			return "", false
		}
		if fresh == entry.key {
			return "", false
		}
		stats.LocalKeys++
		return fresh, true
	}
	for id, entry := range runs {
		if fresh, ok := rewrap(entry); ok {
			m.mu.Lock()
			if live, exists := m.runs[id]; exists && live.remoteKey == entry.key {
				live.remoteKey = fresh
			}
			m.mu.Unlock()
		}
	}
	for ref, entry := range notes {
		if fresh, ok := rewrap(entry); ok {
			m.mu.Lock()
			if note, exists := m.snapshotNotes[ref]; exists && note.Key == entry.key {
				updated := *note
				updated.Key = fresh
				m.snapshotNotes[ref] = &updated
			}
			m.mu.Unlock()
		}
	}
	if stats.LocalKeys > 0 {
		if persistErr := m.persistNow(); persistErr != nil {
			stats.LocalKeysFailed += stats.LocalKeys
			m.log.Error("registry not persisted after re-wrapping its data keys; the file still holds them under the previous master", "error", persistErr)
		}
	}
	if stats.LocalKeysFailed > 0 {
		stats.PreviousKeyNeeded = true
		stats.PreviousKeyNeededFor = append(stats.PreviousKeyNeededFor, fmt.Sprintf("%d data keys in this daemon's own registry could not be moved to the current master", stats.LocalKeysFailed))
	}
	return stats, err
}

// RemoteSnapshots lists the caller snapshots in the bucket.
func (m *Manager) RemoteSnapshots(ctx context.Context) ([]RemoteSnapshot, error) {
	if m.OffHost == nil {
		return nil, fmt.Errorf("%w: this daemon has no remote storage", ErrBadRequest)
	}
	return m.OffHost.ListSnapshots(ctx)
}

// DefaultRemoteSyncInterval and DefaultRemoteGCInterval pace the upkeep
// of remote storage.
const (
	DefaultRemoteSyncInterval = time.Minute
	DefaultRemoteGCInterval   = time.Hour
)

// DefaultRemoteScrubInterval paces the check that what this daemon calls
// durable still is.
const DefaultRemoteScrubInterval = 6 * time.Hour

// kickMaintenance starts remote upkeep unless it is under way. It runs
// beside the reaper, never in it: an upload takes as long as it takes,
// and a run's deadline does not wait for it. And in two parts that do
// not wait for one another: the uploads owed, which can each take
// hours, and everything else — the sync with other daemons, the records
// and deletes owed, eviction, collection and the scrub — which must not
// stand still behind one of them.
func (m *Manager) kickMaintenance() {
	if m.OffHost == nil {
		return
	}
	if m.maintaining.CompareAndSwap(false, true) {
		go func() {
			defer m.maintaining.Store(false)
			m.maintainRegistry(context.Background())
			m.maintainStorage(context.Background())
		}()
	}
	if m.publishing.CompareAndSwap(false, true) {
		go func() {
			defer m.publishing.Store(false)
			m.maintainUploads(context.Background())
		}()
	}
}

// Maintain is one whole round of remote upkeep, in order: records owed
// and the registry sync, uploads that are pending, then local copies to
// drop under pressure, garbage collection and the scrub, each when it
// is due.
func (m *Manager) Maintain(ctx context.Context) {
	m.maintainRegistry(ctx)
	m.maintainUploads(ctx)
	m.maintainStorage(ctx)
}

// maintainRegistry writes the records owed and syncs with remote storage.
func (m *Manager) maintainRegistry(ctx context.Context) {
	now := m.now()
	interval := m.RemoteSyncInterval
	if interval <= 0 {
		interval = DefaultRemoteSyncInterval
	}
	m.mu.Lock()
	syncDue := m.lastSync.IsZero() || !now.Before(m.lastSync.Add(interval))
	m.mu.Unlock()
	if syncDue {
		if _, err := m.SyncRemote(ctx); err != nil {
			m.log.Error("remote registry sync failed; retrying", "error", err)
		}
		m.mu.Lock()
		m.lastSync = now
		m.mu.Unlock()
	} else {
		m.flushTombstones(ctx)
	}
	// A delete a snapshot note owes is the removal of garbage.
	m.finishSnapshotDeletes(ctx)
}

// maintainUploads uploads what is owed. Snapshot notes first: an upload
// they owe pins nothing in the bucket yet, and the sooner it lands the
// less a base that is about to be released makes it a full send.
func (m *Manager) maintainUploads(ctx context.Context) {
	m.retrySnapshotNotes(ctx)
	m.publishPending(ctx)
}

// maintainStorage drops local copies under pressure, collects garbage
// and scrubs, each when it is due.
func (m *Manager) maintainStorage(ctx context.Context) {
	now := m.now()
	gcInterval := m.RemoteGCInterval
	if gcInterval <= 0 {
		gcInterval = DefaultRemoteGCInterval
	}
	scrubInterval := m.RemoteScrubInterval
	if scrubInterval == 0 {
		scrubInterval = DefaultRemoteScrubInterval
	}
	m.mu.Lock()
	gcDue := m.lastGC.IsZero() || !now.Before(m.lastGC.Add(gcInterval))
	// Not all at the first round of a daemon's life: a fleet that
	// restarts together would list the bucket together. But not a whole
	// interval later either: a daemon restarted more often than that
	// would never scrub at all. The first scrub is due somewhere in the
	// first interval, at random.
	if m.lastScrub.IsZero() && scrubInterval > 0 {
		jitter := m.scrubJitter
		if jitter == nil {
			jitter = func(d time.Duration) time.Duration { return rand.N(d) }
		}
		m.lastScrub = now.Add(-jitter(scrubInterval))
	}
	scrubDue := scrubInterval > 0 && !now.Before(m.lastScrub.Add(scrubInterval))
	m.mu.Unlock()
	m.evictUnderPressure(ctx)
	if gcDue {
		if err := m.OffHost.Collect(ctx); err != nil {
			m.log.Error("remote garbage collection failed; retrying", "error", err)
		}
		m.mu.Lock()
		m.lastGC = now
		m.mu.Unlock()
	}
	if scrubDue {
		if stats := m.ScrubRemote(ctx); stats.Unreachable == 0 {
			m.mu.Lock()
			m.lastScrub = now
			m.mu.Unlock()
		}
	}
}

// ScrubStats is what one scrub found.
type ScrubStats struct {
	// Checked is the stopped runs this daemon reports durable; NotWhole
	// how many of them remote storage does not hold whole (no longer
	// reported durable from now on); Unreachable how many could not be
	// checked.
	Checked     int `json:"checked"`
	NotWhole    int `json:"notWhole"`
	Unreachable int `json:"unreachable"`
	// ContentReadBytes is what the scrub that reads fetched in this
	// round; ContentSnapshots how many snapshots it read through;
	// Damaged how many runs it took "durable" back from because a chunk
	// of their chain is not the chunk that was uploaded (they count in
	// NotWhole too).
	ContentReadBytes int64 `json:"contentReadBytes"`
	ContentSnapshots int   `json:"contentSnapshots"`
	Damaged          int   `json:"damaged"`
	// Rechecked is how many failed runs' remembered damaged chunks read
	// whole on a second look and were forgotten.
	Rechecked int `json:"rechecked"`
}

// ScrubRemote asks remote storage again about every stopped run this
// daemon reports durable: the snapshot whole, with everything its
// stream builds on, and the run's record there at the generation this
// daemon knows. A run for which that is not so stops being reported
// durable, loudly; if this host still has its snapshot the next upkeep
// uploads it again, and if it does not, the log says a run is at risk
// and the run says why.
//
// Nothing else looks again: "durable" is otherwise what was true when
// the stop was published, and a collection on another daemon, an
// operator, or the provider can make it false at any time after.
func (m *Manager) ScrubRemote(ctx context.Context) ScrubStats {
	var stats ScrubStats
	if m.OffHost == nil {
		return stats
	}
	type target struct {
		id, ref    string
		generation uint64
	}
	var targets []target
	m.mu.Lock()
	for id, current := range m.runs {
		if current.State == StateStopped && current.Remote != nil && current.Remote.State == RemoteDurable {
			targets = append(targets, target{id, current.snapshot, current.remoteGen})
		}
	}
	m.mu.Unlock()
	sort.Slice(targets, func(i, j int) bool { return targets[i].id < targets[j].id })
	for index, current := range targets {
		if ctx.Err() != nil {
			stats.Unreachable += len(targets) - index
			break
		}
		stats.Checked++
		if m.confirmDurable(ctx, current.id, current.ref, current.generation) {
			continue
		}
		// confirmDurable marked the run when remote storage gave a
		// verdict; anything else was storage not answering, or the run
		// having moved on, which the sync handles.
		view, err := m.Get(current.id)
		switch {
		case err != nil || view.Remote == nil:
		case view.Remote.State == RemoteFailed:
			stats.NotWhole++
		case view.Remote.State == RemoteDurable && view.Remote.Generation == current.generation:
			stats.Unreachable++
		}
	}
	if m.RemoteScrubReadBytes > 0 && ctx.Err() == nil {
		m.scrubContent(ctx, &stats)
	}
	// Whatever the read budget: one chunk per failed run, and the only
	// way such a run ever gets back to durable without a copy here.
	if ctx.Err() == nil {
		m.recheckDamage(ctx, &stats)
	}
	if stats.NotWhole > 0 || stats.Unreachable > 0 {
		m.log.Error("remote storage scrub", "checked", stats.Checked, "notWhole", stats.NotWhole, "unreachable", stats.Unreachable,
			"contentReadBytes", stats.ContentReadBytes, "damaged", stats.Damaged)
	} else {
		m.log.Info("remote storage scrub", "checked", stats.Checked, "contentReadBytes", stats.ContentReadBytes, "contentSnapshots", stats.ContentSnapshots)
	}
	return stats
}

// scrubContent is the scrub that reads: up to RemoteScrubReadBytes of
// the chunks of the stopped runs this daemon still reports durable (and
// of everything they build on), held to the SHA-256 in their manifests.
// A run whose chain has a damaged chunk is no longer reported durable:
// with a whole copy of the damaged snapshot on this host, the upkeep's
// next upload replaces it from there; without one the run says why and
// the log says it is at risk.
func (m *Manager) scrubContent(ctx context.Context, stats *ScrubStats) {
	type target struct {
		id         string
		generation uint64
	}
	byRef := map[string][]target{}
	var refs []string
	m.mu.Lock()
	for id, current := range m.runs {
		if current.State == StateStopped && current.Remote != nil && current.Remote.State == RemoteDurable {
			if byRef[current.snapshot] == nil {
				refs = append(refs, current.snapshot)
			}
			byRef[current.snapshot] = append(byRef[current.snapshot], target{id, current.remoteGen})
		}
	}
	m.mu.Unlock()
	sort.Strings(refs)
	found, err := m.OffHost.ScrubContent(ctx, refs, m.RemoteScrubReadBytes)
	stats.ContentReadBytes, stats.ContentSnapshots = found.ReadBytes, found.Snapshots
	if err != nil {
		m.log.Warn("the scrub that reads could not finish its round; it goes on from there next time", "error", err)
	}
	for _, ref := range found.Damaged {
		for _, current := range byRef[ref] {
			// The same question the scrub asks, which now has the
			// damaged chunk in its answer.
			if m.confirmDurable(ctx, current.id, ref, current.generation) {
				continue
			}
			if view, err := m.Get(current.id); err == nil && view.Remote != nil && view.Remote.State == RemoteFailed {
				stats.NotWhole++
				stats.Damaged++
			}
		}
	}
}

// recheckDamage reads again the one damaged chunk each failed run
// remembers (RemoteState.Damage). Such a run is not among the durable
// runs the scrub reads, and without a copy on this host nothing else
// would ever look at it again: a damage that was a wrong read, or that
// another daemon has repaired since, would keep it failed for good. A
// chunk that reads whole now (or a snapshot uploaded again since) is
// forgotten, and the upkeep's next publish verifies the run and calls it
// durable again.
func (m *Manager) recheckDamage(ctx context.Context, stats *ScrubStats) {
	type target struct {
		id     string
		damage RemoteDamage
	}
	var targets []target
	m.mu.Lock()
	for id, current := range m.runs {
		if current.State == StateStopped && current.Remote != nil && current.Remote.State != RemoteDurable && current.Remote.Damage != nil {
			targets = append(targets, target{id, *current.Remote.Damage})
		}
	}
	m.mu.Unlock()
	sort.Slice(targets, func(i, j int) bool { return targets[i].id < targets[j].id })
	changed := false
	for _, current := range targets {
		whole, err := m.OffHost.RecheckDamage(ctx, current.damage)
		if err != nil || !whole {
			continue
		}
		m.mu.Lock()
		if live, ok := m.runs[current.id]; ok && live.Remote != nil && live.Remote.Damage != nil && *live.Remote.Damage == current.damage {
			state := *live.Remote
			state.Damage = nil
			live.Remote = &state
			changed = true
			stats.Rechecked++
		}
		m.mu.Unlock()
		m.log.Info("a chunk found damaged before reads whole now; the run is published again", "id", current.id, "snapshot", current.damage.Snapshot, "chunk", current.damage.Chunk)
	}
	if changed {
		m.persist()
	}
}

// SnapshotRemote is the off-host side of a caller's snapshot.
type SnapshotRemote struct {
	// State is RemoteDurable or RemoteFailed.
	State string `json:"state"`
	// ID names the snapshot on every daemon sharing the storage: a
	// create with image "snapshot:<id>" boots it anywhere.
	ID          string `json:"id,omitempty"`
	StoredBytes int64  `json:"storedBytes,omitempty"`
	Incremental bool   `json:"incremental,omitempty"`
	Error       string `json:"error,omitempty"`
}

// publishSnapshot uploads a caller's snapshot of a running run. A failure
// is not the end of it: the note (written ahead of the capture) stays
// and the upkeep retries it, so the answer says failed the way a stop
// does — failed so far, with the error — and the ID names the snapshot
// in remote storage whichever way it goes. The listing is how a caller
// learns that a failed one eventually landed.
func (m *Manager) publishSnapshot(ctx context.Context, current *Run, ref string) *SnapshotRemote {
	answer := &SnapshotRemote{}
	if id, ok := m.OffHost.RemoteID(ref); ok {
		answer.ID = id
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.publishTimeout())
	defer cancel()
	uploaded, err := m.upload(ctx, UploadRequest{Run: current.ID, Ref: ref, Base: current.base, Key: current.remoteKey, Purpose: PurposeSnapshot, Tenant: current.tenant, Bases: cloneBases(current.remoteBases)})
	m.mu.Lock()
	if err != nil {
		m.log.Error("snapshot is not durable off the host yet; it exists on this host only and the upload is retried", "id", current.ID, "image", ref, "error", err)
		if note, ok := m.snapshotNotes[ref]; ok && note.State == noteUploading {
			if m.SnapshotRetry <= 0 {
				delete(m.snapshotNotes, ref)
			} else {
				note.State = noteWaiting
			}
		}
		m.mu.Unlock()
		m.persist()
		answer.State = RemoteFailed
		answer.Error = err.Error()
		return answer
	}
	delete(m.snapshotNotes, ref)
	m.keepSnapshotKeyLocked(current.ID, current.remoteKey, uploaded.Key)
	m.mu.Unlock()
	m.persist()
	m.log.Info("snapshot is durable off the host", "id", current.ID, "image", ref, "storedBytes", uploaded.StoredBytes, "incremental", uploaded.Incremental, "took", uploaded.Took.String())
	answer.State = RemoteDurable
	answer.StoredBytes = uploaded.StoredBytes
	answer.Incremental = uploaded.Incremental
	return answer
}

// keepSnapshotKeyLocked stores a run's wrapped data key on the run when
// it is new or has changed — a rotation re-wraps on write, and the run's
// next upload should carry the new spelling, not the retired one.
// An upload can finish after the run has switched to a different key.
func (m *Manager) keepSnapshotKeyLocked(id, previous, key string) {
	if key == "" {
		return
	}
	if live, ok := m.runs[id]; ok && live.remoteKey == previous && live.remoteKey != key {
		live.remoteKey = key
	}
}

// portableImage is the prefix of a create's image that names a snapshot
// by its ID instead of by this host's reference for it.
const portableImage = "snapshot:"

// resolveImage turns "snapshot:<id>" into this host's reference;
// portable says it did. Without remote storage the prefix means nothing
// and the image is whatever the driver makes of the string, as it was
// before remote storage existed: "snapshot:v1" is an ordinary image name
// to the Docker driver.
func (m *Manager) resolveImage(image string) (ref string, portable bool, err error) {
	id, ok := strings.CutPrefix(image, portableImage)
	if !ok || m.OffHost == nil {
		return image, false, nil
	}
	ref, ok = m.OffHost.Ref(id)
	if !ok {
		return "", false, fmt.Errorf("%w: image %q does not name a snapshot", ErrBadRequest, image)
	}
	return ref, true, nil
}

// admitPortable decides whether a snapshot named by its ID may be booted
// by a create. A caller's snapshot may. A run's stop snapshot may not:
// it is that run's disk, it goes when the run does, and whoever may use
// it names the run (resume, or fork, which also keeps the snapshot
// alive). An ID is not a capability for another run's state.
func (m *Manager) admitPortable(ctx context.Context, ref string) error {
	m.mu.Lock()
	owner := ""
	for id, current := range m.runs {
		if current.snapshot == ref || current.base == ref || slices.Contains(current.checkpoints, ref) {
			owner = id
		}
	}
	m.mu.Unlock()
	if owner != "" {
		return fmt.Errorf("%w: %w: that snapshot is the stop of run %s; resume or fork the run", ErrBadRequest, ErrNotCallerSnapshot, owner)
	}
	purpose, of, found, err := m.OffHost.SnapshotPurpose(ctx, ref)
	local := false
	if err != nil || !found {
		// Not (known to be) in remote storage: only what this host has
		// and no run holds can be meant, a snapshot whose upload is
		// still owed.
		has, hasErr := m.OffHost.HasLocal(ctx, ref)
		local = hasErr == nil && has
	}
	switch {
	case err != nil && !local:
		return fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
	case err == nil && !found && !local:
		return fmt.Errorf("%w: no such snapshot on this host or in remote storage", ErrNotFound)
	case err == nil && found && purpose != PurposeSnapshot:
		return fmt.Errorf("%w: %w: that snapshot is the stop of run %s; resume or fork the run", ErrBadRequest, ErrNotCallerSnapshot, of)
	}
	return nil
}

// withoutRef returns refs without ref.
func withoutRef(refs []string, ref string) []string {
	if ref == "" {
		return refs
	}
	return slices.DeleteFunc(slices.Clone(refs), func(candidate string) bool { return candidate == ref })
}

// rememberDamage hands remote storage, after a restart, the damaged
// chunks the registry remembers (RemoteState.Damage): until a read finds
// them whole or the snapshot is uploaded again, they keep the runs that
// depend on them from being called durable, or losing their local copy.
func (m *Manager) rememberDamage() {
	if m.OffHost == nil {
		return
	}
	var damages []RemoteDamage
	m.mu.Lock()
	for _, current := range m.runs {
		if current.Remote != nil && current.Remote.Damage != nil {
			damages = append(damages, *current.Remote.Damage)
		}
	}
	m.mu.Unlock()
	for _, damage := range damages {
		m.OffHost.RememberDamage(damage)
	}
}
