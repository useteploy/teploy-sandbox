package run

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/useteploy/teploy-sandbox/accessgrant"
)

// Persistent runs. A run is either running (it has a container) or
// stopped (its filesystem is a snapshot image and nothing else exists).
// Stop and resume move one run between the two under the same ID; fork
// starts a second run from the first one's filesystem.
//
// Snapshot images made here are owned by the registry, unlike the ones
// POST /v1/runs/{id}/snapshot hands to the caller. Docker refuses to
// delete an image while a container created from it exists, so ownership
// follows the container: a ref is deleted when the last run holding it —
// as its stop snapshot, or as the image its container booted from — lets
// go (releaseImages).

const (
	StateRunning = "running"
	StateStopped = "stopped"

	OnExpireDestroy = "destroy"
	OnExpireStop    = "stop"

	// DefaultStoppedRetention is how long a stopped run is kept.
	DefaultStoppedRetention = 14 * 24 * time.Hour

	// StopGrace bounds how long past its deadline a stop-on-expire run may
	// keep running while its stop keeps failing (an exec in flight at every
	// tick, a capture that cannot complete). After it the run is destroyed:
	// every run dies, and a container that can never be captured must not
	// hold a host forever.
	StopGrace = time.Hour
)

// ParseOnExpire resolves the wire value of onExpire; absent is "destroy",
// what every run did before the field existed.
func ParseOnExpire(raw string) (string, error) {
	switch raw {
	case "", OnExpireDestroy:
		return OnExpireDestroy, nil
	case OnExpireStop:
		return OnExpireStop, nil
	default:
		return "", fmt.Errorf("%w: onExpire must be \"destroy\" or \"stop\", got %q", ErrBadRequest, raw)
	}
}

// Label bounds. Labels ride on every list response and in the registry
// file, so both the count and the sizes are capped.
const (
	maxLabels          = 16
	maxLabelValueBytes = 256
)

var labelKeyShape = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62})$`)

// ValidateLabels checks a run's labels: at most 16, keys of 1–63
// lowercase alphanumerics, dots, dashes and underscores starting with an
// alphanumeric, values of at most 256 bytes with no control characters.
func ValidateLabels(labels map[string]string) error {
	if len(labels) > maxLabels {
		return fmt.Errorf("%w: %d labels, at most %d", ErrBadRequest, len(labels), maxLabels)
	}
	for key, value := range labels {
		if !labelKeyShape.MatchString(key) {
			return fmt.Errorf("%w: label key %q must match %s", ErrBadRequest, key, labelKeyShape)
		}
		if len(value) > maxLabelValueBytes {
			return fmt.Errorf("%w: label %s is %d bytes, at most %d", ErrBadRequest, key, len(value), maxLabelValueBytes)
		}
		for _, r := range value {
			if unicode.IsControl(r) {
				return fmt.Errorf("%w: label %s contains a control character", ErrBadRequest, key)
			}
		}
	}
	return nil
}

// stoppedErr is the one answer every container-needing call gives a
// stopped run.
func stoppedErr(id string) error {
	return fmt.Errorf("%w: run %s has no container until it is resumed (POST /v1/runs/%s/resume)", ErrStopped, id, id)
}

// beginStopped is beginCapture for a stopped run: it takes the run's
// exclusivity so resume, fork and delete cannot interleave.
func (m *Manager) beginStopped(id string) (*Run, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.runs[id]
	if !ok {
		return nil, nil, ErrNotFound
	}
	if current.State != StateStopped {
		return nil, nil, fmt.Errorf("%w: run %s is not stopped", ErrRunning, id)
	}
	if current.exclusive || current.removing {
		return nil, nil, ErrBusy
	}
	current.exclusive = true
	snapshot := *current
	return &snapshot, func() { m.mu.Lock(); current.exclusive = false; m.mu.Unlock() }, nil
}

// Stop captures a running run's filesystem, removes its container and
// keeps the record: the run is then "stopped" until Resume, and costs
// nothing but the snapshot's disk.
//
// It needs an idle run, exactly like Snapshot. There is no half state: if
// the capture fails nothing changed, and if the container cannot be
// removed after a good capture the run stays running and the capture is
// thrown away — a stopped record beside a live container would let a
// resume collide with it, and would let the container drift from the
// snapshot that claims to be it.
//
// With remote storage the stop then publishes the run (publishHeld): the
// answer's `remote` says whether it is durable off the host. A stop whose
// upload fails is still a stop, with its snapshot on this host; it says
// so and is retried.
func (m *Manager) Stop(ctx context.Context, id string) (*Run, error) {
	return m.stopIf(ctx, id, nil, true, true)
}

// stopIf is Stop, gated on due when it is given (see destroyIf): due sees
// the copy taken under the lock together with the capture admission.
// publish uploads the stop before returning; without it the run is left
// pending for the remote upkeep. allowPause permits keeping the VM paused
// in --vm-stop-grace when enabled (false on daemon Shutdown).
func (m *Manager) stopIf(ctx context.Context, id string, due func(*Run) bool, publish, allowPause bool) (*Run, error) {
	current, release, err := m.beginCaptureCtx(ctx, id)
	if errors.Is(err, ErrStopped) {
		return nil, fmt.Errorf("%w: run %s is already stopped", ErrStopped, id)
	}
	if err != nil {
		return nil, err
	}
	defer release()
	if due != nil && !due(current) {
		return nil, errNotDue
	}
	m.mu.Lock()
	m.runs[id].pausedEvicted = false
	m.mu.Unlock()
	ref, image, paused, memoryNote, err := m.captureWithMemory(ctx, current, allowPause)
	if err != nil {
		return nil, err
	}
	// The last look at the container's counters before they go with it.
	m.sampleRun(context.WithoutCancel(ctx), id, current.ContainerID, current.instance, current.usageGen, false, usageStopTimeout)
	// Detached from the request: a caller that gives up once the capture
	// exists must not abort the removal half way. A cancelled removal is
	// reported as failed although the runtime may still carry it out, and
	// the capture — then the only copy of the run — would be thrown away.
	// No access stream outlives the container, and none is admitted from
	// here until the run is running again.
	m.mu.Lock()
	m.runs[id].accessClosing = true
	m.mu.Unlock()
	m.closeAccessRun(id, "stopped")
	if !paused {
		attempt, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		err = m.runtime.Remove(attempt, current.ContainerID)
		cancel()
		if err != nil {
			m.mu.Lock()
			m.runs[id].accessClosing = false
			m.mu.Unlock()
			m.removeImage(ref)
			// The image was saved beside a snapshot that is thrown away, of a
			// VM that runs on: nobody's.
			m.releaseMemory(image)
			return nil, fmt.Errorf("stop run %s: container not removed, run left running: %w", id, err)
		}
		// Only now, with the container provably gone, give back what it held.
		m.closeEgress(id)
	}
	m.releaseWarm(current)

	m.mu.Lock()
	live := m.runs[id]
	now := m.now()
	retainUntil := now.Add(m.StoppedRetention)
	live.State = StateStopped
	live.accessClosing = false
	live.ContainerID = ""
	stillPaused := paused && !live.pausedEvicted
	if stillPaused {
		// Record the VM's cumulative counters folded into usageCarry so an
		// in-place paused resume subtracts them rather than double-counting.
		live.pausedUsage = UsageSample{
			CPUUsec: addCounter(live.usageBase.CPUUsec, live.usageLive.CPUUsec),
			RxBytes: addCounter(live.usageBase.RxBytes, live.usageLive.RxBytes),
			TxBytes: addCounter(live.usageBase.TxBytes, live.usageLive.TxBytes),
		}
	} else {
		live.pausedUsage = UsageSample{}
	}
	foldUsageLocked(live)
	live.CacheDir = ""
	live.CachePath = ""
	// The lease dies with the container; leaseGen stays, so a credential
	// from before the stop can never pass the fence after a resume.
	live.Lease = nil
	if !live.runningSince.IsZero() {
		if stretch := now.Sub(live.runningSince); stretch > 0 {
			live.runningFor += stretch
		}
	}
	live.runningSince = time.Time{}
	live.StoppedAt = &now
	live.RetainUntil = &retainUntil
	live.snapshot = ref
	live.remotePinKID, live.remotePinSHA256 = "", ""
	live.remoteWasDurable = false
	// What the stop saved of the VM's memory, if anything (memory.go).
	live.memory, live.memoryNote = image, memoryNote
	live.remoteMemory = nil
	prevCpMem := live.checkpointMemory
	live.checkpointMemory = nil
	live.lastMemoryCheckpointAt, live.lastMemoryCheckpointFailed = time.Time{}, false
	live.paused = stillPaused
	live.resumedFrom = ""
	live.lastCheckpoint = nil
	live.nextCheckpointAt = time.Time{}
	released := append(slices.Clone(live.images), live.checkpoints...)
	live.images = nil
	live.checkpoints = nil
	if m.OffHost != nil {
		// The previous upload stays (as the run's base) until this stop
		// is durable: the upload is sent against it.
		released = withoutRef(released, live.base)
		if live.Remote == nil || live.Remote.State != RemoteSuperseded {
			setRemoteLocked(live, RemoteState{State: RemotePending, Local: true})
		}
	}
	view := m.viewLocked(live)
	m.mu.Unlock()

	// Whatever the old container was created from is free to go.
	m.releaseImages(released)
	m.releaseMemory(prevCpMem)
	m.persist()
	if image != nil {
		m.log.Info("run stopped", "id", id, "snapshot", ref, "retainUntil", retainUntil, "memory", image.ID)
	} else {
		m.log.Info("run stopped", "id", id, "snapshot", ref, "retainUntil", retainUntil, "memory", "none", "memoryWhy", memoryNote.reason())
	}
	if m.OffHost != nil && publish {
		// Its outcome is in the run, not in the error: the run is
		// stopped either way. Detached from the caller: a client that
		// hangs up must not leave a stop half published.
		_ = m.publishHeld(context.WithoutCancel(ctx), id)
		return m.Get(id)
	}
	return view, nil
}

// Resume recreates a stopped run's container from its stop snapshot with
// the settings the run was created with, under the same ID, and gives it
// a fresh deadline. A failed resume leaves the run stopped with its
// snapshot intact.
func (m *Manager) Resume(ctx context.Context, id string, ttlSec int) (*Run, error) {
	return m.ResumeWith(ctx, id, ResumeRequest{TTLSec: ttlSec})
}

// ResumeRequest is the POST /v1/runs/{id}/resume body.
type ResumeRequest struct {
	TTLSec int `json:"ttlSec,omitempty"`
	// Takeover resumes a run that remote storage says another daemon is
	// running, from its last stop. It is the caller's statement that the
	// other daemon is gone: this daemon cannot know. Only with remote
	// storage.
	Takeover bool `json:"takeover,omitempty"`
	// AccessEpoch is the caller's stored access epoch of the run (access
	// on only; ignored otherwise): the run resumes with at least it.
	AccessEpoch int64 `json:"accessEpoch,omitempty"`
	// Key custody fields (additive; refused when --remote-kms is unset).
	Keys   *KeyBundle        `json:"keys,omitempty"`
	Bases  map[string]string `json:"bases,omitempty"`
	Expect *RemoteExpect     `json:"expect,omitempty"`
}

func (r ResumeRequest) String() string {
	return fmt.Sprintf("ResumeRequest{ttlSec:%d takeover:%t keys:%v}", r.TTLSec, r.Takeover, r.Keys)
}
func (r ResumeRequest) GoString() string { return r.String() }
func (r ResumeRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("ttlSec", r.TTLSec),
		slog.Bool("takeover", r.Takeover),
		slog.Any("keys", r.Keys),
	)
}

// ResumeWith is Resume with every option.
//
// With remote storage a run does not have to be known here: one stopped
// on another daemon is looked up, its snapshot fetched, and it is resumed
// here. Before anything boots this daemon makes itself the run's holder
// in remote storage, with a write only one daemon can make: of two
// daemons resuming the same run, one boots it and the other is told the
// run is held (409). A run whose ownership cannot be checked because
// storage is unreachable is not resumed.
func (m *Manager) ResumeWith(ctx context.Context, id string, req ResumeRequest) (*Run, error) {
	defer req.Keys.Wipe()
	ttl, err := resolveTTL(req.TTLSec)
	if err != nil {
		return nil, err
	}
	if m.access != nil && !ValidResumeEpoch(req.AccessEpoch) {
		// An epoch at (or a hair below) the maximum could never be raised
		// again: the run could not be revoked, and a move would not
		// revoke either.
		return nil, fmt.Errorf("%w: accessEpoch must be 0-%d", ErrBadRequest, int64(accessgrant.MaxEpoch-accessEpochHeadroom))
	}
	if req.Takeover && m.OffHost == nil {
		return nil, fmt.Errorf("%w: takeover needs remote storage, and this daemon has none", ErrBadRequest)
	}
	custody := m.custody()
	if custody == nil {
		if req.Keys != nil || req.Bases != nil || req.Expect != nil {
			return nil, fmt.Errorf("%w: key custody is not enabled on this daemon (--remote-kms)", ErrBadRequest)
		}
	}
	if err := validateBases(req.Bases); err != nil {
		return nil, err
	}
	if err := validateExpect(req.Expect, true, req.Takeover); err != nil {
		return nil, err
	}

	m.mu.Lock()
	localBefore, wasKnown := m.runs[id]
	var localTenant string
	var localRemoteGen uint64
	if wasKnown {
		localTenant = localBefore.tenant
		localRemoteGen = localBefore.remoteGen
	}
	m.mu.Unlock()

	var holdKey PushedKey
	hasHoldKey := false
	expectTenant := localTenant
	if custody != nil && m.OffHost.Pushed() {
		if req.Keys == nil || req.Keys.Hold == nil {
			return nil, fmt.Errorf("%w: keys.hold is required to resume in pushed key-custody mode", ErrBadRequest)
		}
		holdKey = *req.Keys.Hold
		defer func() { holdKey.Raw = "" }()
		hasHoldKey = true
		holdTenant, _, err := validatePushedKeyShape(holdKey, localTenant, id)
		if err != nil {
			return nil, err
		}
		expectTenant = holdTenant
		if (!wasKnown || localRemoteGen > 0) && req.Expect == nil {
			return nil, fmt.Errorf("%w: expect is required to resume a remote run in pushed mode", ErrBadRequest)
		}
		if len(req.Keys.Open) > 0 {
			releaseOpen, err := custody.SupplyOpenKeys(expectTenant, id, req.Keys.Open)
			if err != nil {
				return nil, err
			}
			defer releaseOpen()
		}
	} else if custody != nil && req.Keys != nil && req.Keys.HasRaw() {
		return nil, fmt.Errorf("%w: pushed keys are only accepted in pushed mode (--remote-kms pushed)", ErrBadRequest)
	}

	recInfo, err := m.refreshRemoteWithExpect(ctx, id, req.Takeover, true, req.Expect, expectTenant)
	if err != nil {
		return nil, err
	}
	// If this call freshly adopted an unknown run in pushed mode and fails
	// with 428 (or expect/corrupt) before claiming, drop the transient entry
	// so the retry sees a clean slate and unchanged S3 generation.
	dropTransient := func() {
		if wasKnown {
			return
		}
		m.mu.Lock()
		if live, ok := m.runs[id]; ok && live.State == StateStopped {
			delete(m.runs, id)
		}
		m.mu.Unlock()
		m.persist()
	}
	current, release, err := m.beginStopped(id)
	if err != nil {
		return nil, err
	}
	defer release()
	if custody != nil && !current.remoteLegacy && expectTenant != "" && current.tenant != "" && current.tenant != expectTenant {
		dropTransient()
		return nil, fmt.Errorf("%w: run %s belongs to tenant %s, not %s", ErrBadRequest, id, current.tenant, expectTenant)
	}
	if m.access != nil {
		// Before the claim below, so that the run's record carries it:
		// a run that moved here, or whose caller knows a later epoch,
		// resumes with its grants revoked.
		m.mu.Lock()
		m.moveAccessLocked(m.runs[id], req.AccessEpoch)
		m.mu.Unlock()
		m.persist()
	}
	durable := false
	oldKID := current.remoteKID
	newKID := ""
	memTenant := expectTenant
	if memTenant == "" {
		memTenant = current.tenant
	}
	memKID := current.remoteKID
	if m.OffHost != nil {
		durable = current.Remote != nil && current.Remote.State == RemoteDurable
		ensureOpts := EnsureOptions{
			Tenant:    expectTenant,
			Run:       id,
			Bases:     req.Bases,
			LegacyRun: legacyRunOf(req.Expect, id),
		}
		if ensureOpts.Tenant == "" {
			ensureOpts.Tenant = current.tenant
		}
		if req.Expect != nil {
			if req.Expect.KID == LegacyKID {
				ensureOpts.ExpectKID = LegacyKID
			} else if req.Takeover && recInfo.present && recInfo.state == RecordRunning {
				// Takeover from an authenticated v2 RecordRunning: the running
				// record's sealed section (authenticated under expect.kid)
				// pins the exact hold key ID and stream SHA-256 of the stop
				// snapshot it resumed from. Refuse if the pin is absent so an
				// earlier holder's forged snapshot can never be substituted.
				if recInfo.pinKID == "" || recInfo.pinSHA256 == "" {
					dropTransient()
					return nil, fmt.Errorf("%w: running record of run %s has no authenticated snapshot pin for takeover", ErrRemoteConflict, id)
				}
				ensureOpts.ExpectKID = recInfo.pinKID
				ensureOpts.ExpectStreamSHA256 = recInfo.pinSHA256
				if recInfo.pinKID == LegacyKID {
					ensureOpts.LegacyRun = id
				}
			} else {
				ensureOpts.ExpectKID = req.Expect.KID
			}
		}
		if ensureOpts.ExpectKID != "" {
			memKID = ensureOpts.ExpectKID
		}
		if custody != nil && m.OffHost.Pushed() {
			// In pushed mode, restore and verify the snapshot chain BEFORE
			// persisting the new hold key or writing RecordRunning, so a 428
			// (missing ancestor key) never mutates HoldCache or bumps S3
			// generation (which would invalidate expect.generation on retry).
			if current.Remote != nil && current.Remote.State == RemoteSuperseded {
				return nil, fmt.Errorf("%w: run %s was taken over by another daemon; this copy can be forked or deleted, not resumed", ErrRemoteConflict, current.ID)
			}
			_, pin, err := m.ensureLocalFor(ctx, current.snapshot, ensureOpts)
			if err != nil {
				if !wasKnown {
					dropTransient()
				}
				return nil, err
			}
			// Defensive invariant: the verified pin returned by the single
			// EnsureCustody read MUST match ensureOpts (never a second read).
			if ensureOpts.ExpectKID != "" && pin.KID != "" && pin.KID != ensureOpts.ExpectKID {
				if !wasKnown {
					dropTransient()
				}
				return nil, fmt.Errorf("%w: snapshot %s verified under key %s, expected %s", ErrRemoteConflict, current.snapshot, pin.KID, ensureOpts.ExpectKID)
			}
			if ensureOpts.ExpectStreamSHA256 != "" && pin.StreamSHA256 != ensureOpts.ExpectStreamSHA256 {
				if !wasKnown {
					dropTransient()
				}
				return nil, fmt.Errorf("%w: snapshot %s stream hash %s does not match pinned hash %s", ErrRemoteConflict, current.snapshot, pin.StreamSHA256, ensureOpts.ExpectStreamSHA256)
			}
			prevTenant, prevKey, prevKID, prevLegacy, prevBases := current.tenant, current.remoteKey, current.remoteKID, current.remoteLegacy, cloneBases(current.remoteBases)
			restoreKey, discardBackup := custody.BackupHoldKey(id)
			defer discardBackup()
			rollbackHoldKey := func() {
				if !wasKnown {
					dropTransient()
					if newKID != "" {
						m.eraseHoldKey(id, newKID)
					}
					return
				}
				m.mu.Lock()
				if live, ok := m.runs[id]; ok {
					live.tenant = prevTenant
					live.remoteKey = prevKey
					live.remoteKID = prevKID
					live.remoteLegacy = prevLegacy
					live.remoteBases = prevBases
				}
				m.mu.Unlock()
				if newKID != "" {
					if rErr := restoreKey(newKID); rErr != nil {
						m.log.Error("failed to roll back hold key after failed resume", "id", id, "error", rErr)
					}
				}
			}
			if hasHoldKey {
				kid, wrapped, err := custody.PutHoldKey(expectTenant, id, holdKey)
				if err != nil {
					if !wasKnown {
						dropTransient()
					}
					return nil, err
				}
				newKID = kid
				m.mu.Lock()
				live := m.runs[id]
				live.tenant = expectTenant
				live.remoteKey = wrapped
				live.remoteKID = kid
				live.remoteLegacy = false
				live.remoteBases = cloneBases(req.Bases)
				m.mu.Unlock()
				current.tenant = expectTenant
				current.remoteKey = wrapped
				current.remoteKID = kid
			}
			wasHeld := current.remoteHeld
			forceAdvance := wasHeld && hasHoldKey && prevKID != "" && newKID != "" && newKID != prevKID
			if err := m.claimHeld(ctx, current, pin, forceAdvance); err != nil {
				rollbackHoldKey()
				return nil, err
			}
			if wasHeld && !forceAdvance {
				if err := m.writeAccessHeld(ctx, id); err != nil {
					rollbackHoldKey()
					m.unclaimHeld(ctx, id)
					return nil, remoteErr(fmt.Errorf("the run's raised access epoch: %w", err))
				}
			}
		} else {
			var pin SnapshotPin
			if custody != nil && current.remoteGen > 0 {
				var pinErr error
				pin, pinErr = custody.SnapshotPin(ctx, current.snapshot, ensureOpts.LegacyRun)
				if pinErr != nil {
					return nil, pinErr
				}
				if ensureOpts.ExpectKID != "" && pin.KID != "" && pin.KID != ensureOpts.ExpectKID {
					return nil, fmt.Errorf("%w: snapshot %s is under key %s, expected %s", ErrRemoteConflict, current.snapshot, pin.KID, ensureOpts.ExpectKID)
				}
				if ensureOpts.ExpectStreamSHA256 != "" && pin.StreamSHA256 != ensureOpts.ExpectStreamSHA256 {
					return nil, fmt.Errorf("%w: snapshot %s stream hash %s does not match pinned hash %s", ErrRemoteConflict, current.snapshot, pin.StreamSHA256, ensureOpts.ExpectStreamSHA256)
				}
			}
			if err := m.claimHeld(ctx, current, pin, false); err != nil {
				return nil, err
			}
			if current.remoteHeld {
				// The claim was made before this resume (a takeover, or a
				// resume a crash or a failed give-back interrupted), so the
				// record may still carry an epoch from before the move —
				// whether or not this resume raised it (a retry raises
				// nothing: the move is spent). Write the run's access state
				// there before anything boots (a no-op when the record is
				// in step): a daemon that takes the run over from that
				// record next must land above every grant this one
				// honours, not on the same epoch.
				if err := m.writeAccessHeld(ctx, id); err != nil {
					m.unclaimHeld(ctx, id)
					return nil, remoteErr(fmt.Errorf("the run's raised access epoch: %w", err))
				}
			}
			// From here a failure gives the run back (unclaimHeld).
			// The run's own snapshot: it holds the reference itself, so
			// whether the fetch materialized it changes nothing.
			if _, _, err := m.ensureLocalFor(ctx, current.snapshot, ensureOpts); err != nil {
				m.unclaimHeld(ctx, id)
				return nil, err
			}
			if custody != nil && req.Bases != nil {
				m.mu.Lock()
				if live, ok := m.runs[id]; ok {
					live.remoteBases = cloneBases(req.Bases)
				}
				m.mu.Unlock()
			}
		}
	}
	if err := m.clearLeftover(ctx, current); err != nil {
		if m.OffHost != nil {
			m.unclaimHeld(ctx, id)
		}
		return nil, err
	}
	// Resume ladder step 1: if the run's VM is still paused in --vm-stop-grace
	// for this exact stop snapshot, resume it directly in place (keeping its
	// slot, IP, MAC, and TCP connections). On any failure, fall cleanly through
	// to step 2 (memory image restore) and step 3 (cold disk boot).
	var (
		res      bootResult
		leftover string
	)
	resumedPaused := false
	if pk := m.pausedKeeper(); pk != nil {
		containerID, ok, pauseErr := pk.ResumePaused(ctx, id, current.snapshot)
		if ok {
			res = bootResult{containerID: containerID, user: current.User, resumedFrom: ResumedFromPaused}
			resumedPaused = true
			m.memorySpent(id, current.memory, "")
		} else if pauseErr != nil {
			if ctx.Err() != nil {
				// Never fall through to boot while an in-flight eviction may
				// still be tearing down this run's netns/proxy.
				if m.OffHost != nil {
					m.unclaimHeld(ctx, id)
				}
				return nil, pauseErr
			}
			m.log.Warn("paused VM resume failed; falling back to memory/disk resume", "id", id, "error", pauseErr)
		}
	}
	if !resumedPaused {
		bootMem := current.memory
		var fetchedMem *MemoryImage
		var fetchNote string
		if bootMem == nil && current.remoteMemory != nil && m.OffHost != nil && m.MemoryImages != nil {
			// Cross-host memory restore (R1): fetch only when hostClass matches;
			// any mismatch or fetch/import error falls back cleanly to disk.
			fetchedMem, fetchNote = m.fetchRemoteMemory(ctx, id, current, memTenant, memKID)
			if fetchedMem != nil {
				bootMem = fetchedMem
			}
		}
		// The snapshot is under SnapshotRepo, so a warm run takes the
		// restore path in boot: empty volume, seeded from the image.
		res, leftover, err = m.boot(ctx, bootRequest{
			id:      id,
			image:   current.snapshot,
			env:     current.env,
			network: current.Network,
			extra:   current.egressAllow,
			limits:  current.limits,
			user:    current.User,
			warm:    current.warmReq,
			memory:  bootMem,
		})
		if fetchedMem != nil {
			// A VM restored from fetchedMem holds a mapper reference until it
			// exits; one that fell back to disk (or failed) destroys it now.
			m.releaseMemory(fetchedMem)
		}
		if fetchedMem == nil && fetchNote != "" && res.memoryNote == "" {
			res.memoryNote = fetchNote
		}
		// The image was the record's while the run was stopped; a resume
		// that tried it, whichever way it went, leaves it released (a VM
		// restored from it keeps it until it is gone). A resume refused
		// before it reached the image leaves the image for the next one.
		if !errors.Is(err, ErrMemoryNotTried) {
			m.memorySpent(id, current.memory, res.memoryNote)
		}
		if err != nil {
			if leftover != "" {
				// The container name derives from the run ID, so this one
				// blocks the next resume until it is gone; the reaper and
				// the next resume both retry the removal.
				m.mu.Lock()
				m.runs[id].leftover = leftover
				m.mu.Unlock()
			}
			if m.OffHost != nil {
				m.unclaimHeld(ctx, id)
			}
			return nil, err
		}
	}

	if custody != nil && oldKID != "" && newKID != "" && oldKID != newKID {
		custody.ForgetHoldKeyMemory(oldKID)
	}

	m.mu.Lock()
	live := m.runs[id]
	now := m.now()
	live.State = StateRunning
	live.ContainerID = res.containerID
	live.User = res.user
	live.CacheDir = res.cacheDir
	live.CachePath = res.cachePath
	live.ExpiresAt = now.Add(ttl)
	live.StoppedAt = nil
	live.RetainUntil = nil
	live.runningSince = now
	// A running run has no memory image; it says how it came back. A
	// daemon that keeps images says it of every resume, and one that had
	// no image for this run booted it from its disk like any other.
	live.memory, live.memoryNote = nil, nil
	live.remoteMemory = nil
	live.lastMemoryCheckpointAt, live.lastMemoryCheckpointFailed = time.Time{}, false
	live.paused = false
	live.pausedEvicted = false
	if resumedPaused {
		live.usageBase = live.pausedUsage
	} else {
		live.usageBase = UsageSample{}
	}
	live.pausedUsage = UsageSample{}
	live.resumedFrom = res.resumedFrom
	if live.resumedFrom == "" && m.MemoryImages != nil {
		live.resumedFrom = ResumedFromDisk
	}
	if cpInterval, err := m.resolveCheckpointInterval(0, live.checkpointInterval); err == nil {
		live.checkpointInterval = cpInterval
		if cpInterval > 0 {
			live.nextCheckpointAt = now.Add(cpInterval)
		} else {
			live.nextCheckpointAt = time.Time{}
		}
	}
	live.lastCheckpoint = nil
	// The new container was created from the stop snapshot, so the ref
	// moves from "this run's filesystem" to "an image this run holds".
	live.snapshot = ""
	live.images = []string{current.snapshot}
	shared := m.imageHolderLocked(current.snapshot, id) != ""
	if m.OffHost != nil {
		if live.Remote == nil || live.Remote.State != RemoteSuperseded {
			live.Remote = nil
		}
		if durable {
			// The snapshot is in remote storage: the next stop is sent
			// against it, so it stays for as long as the run does.
			if live.base != "" && live.base != current.snapshot {
				defer m.releaseImages([]string{live.base})
			}
			live.base = current.snapshot
			shared = true
		}
	}
	m.mu.Unlock()
	// Persisted before the delete below: if the daemon dies in between,
	// the next life finds the ref listed and removes it.
	m.persist()

	// The snapshot has done its job. Deleting it now is best effort:
	// Docker's classic image store refuses while the container created
	// from it exists, and then the ref stays on the run and goes when the
	// container does (the next stop, or destroy).
	if !shared {
		if err := m.tryRemoveImage(current.snapshot); err != nil {
			m.log.Info("stop snapshot still in use; it is deleted when the run's container is removed", "id", id, "image", current.snapshot, "error", err)
		} else {
			m.mu.Lock()
			if live, ok := m.runs[id]; ok {
				live.images = slices.DeleteFunc(slices.Clone(live.images), func(ref string) bool { return ref == current.snapshot })
			}
			m.mu.Unlock()
			m.persist()
		}
	}
	if res.resumedFrom != "" && res.memoryNote != "" {
		m.log.Info("run resumed", "id", id, "user", res.user, "expiresAt", now.Add(ttl), "from", res.resumedFrom, "memoryWhy", res.memoryNote)
	} else if res.resumedFrom != "" {
		m.log.Info("run resumed", "id", id, "user", res.user, "expiresAt", now.Add(ttl), "from", res.resumedFrom)
	} else {
		m.log.Info("run resumed", "id", id, "user", res.user, "expiresAt", now.Add(ttl))
	}
	return m.Get(id)
}

// ForkRequest is the POST /v1/runs/{id}/fork body. Labels and OnExpire
// replace the source's when given and are inherited when absent.
type ForkRequest struct {
	TTLSec   int               `json:"ttlSec,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	OnExpire string            `json:"onExpire,omitempty"`
	// CheckpointSec optionally overrides the source's periodic disk checkpoint
	// cadence for forked children (minimum 60, at most --checkpoint-interval;
	// 0 inherits from the source or daemon).
	CheckpointSec int `json:"checkpointSec,omitempty"`
	// Count is how many children the fork makes, 1 (absent) to
	// MaxForkCount, from one capture of the source. Force lets a fork of
	// a running source go on while recoverable execs are in flight in it
	// (otherwise 409 busy, as for any capture): the source keeps running
	// them, and the children end the ones they inherit. Both need a
	// driver that keeps memory images (--vm-memory-snapshots); a daemon
	// without one refuses them (400) rather than make one child.
	Count int  `json:"count,omitempty"`
	Force bool `json:"force,omitempty"`
	// ID (for count <= 1) or IDs (for count > 1) optionally supply child
	// ULIDs (required in pushed key-custody mode so each child's wrapped
	// hold key binds to its run ID).
	ID  string   `json:"id,omitempty"`
	IDs []string `json:"ids,omitempty"`
	// Key custody fields (additive; refused when --remote-kms is unset).
	Tenant string            `json:"tenant,omitempty"`
	Keys   *KeyBundle        `json:"keys,omitempty"`
	Bases  map[string]string `json:"bases,omitempty"`
	Expect *RemoteExpect     `json:"expect,omitempty"`
}

func (r ForkRequest) String() string {
	return fmt.Sprintf("ForkRequest{id:%q count:%d tenant:%q keys:%v}", r.ID, r.Count, r.Tenant, r.Keys)
}
func (r ForkRequest) GoString() string { return r.String() }
func (r ForkRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", r.ID),
		slog.Int("count", r.Count),
		slog.String("tenant", r.Tenant),
		slog.Any("keys", r.Keys),
	)
}

// Fork starts a new run from the source's filesystem with the source's
// settings. A running source is captured (it must be idle, as for
// Snapshot) and keeps running; a stopped source lends its stop snapshot,
// which stays the source's.
//
// With a driver that keeps memory images, a running source is forked
// from its memory as well (fork_memory.go): one pause saves both, and
// the child is restored from the memory, or booted from the disk when it
// cannot be.
func (m *Manager) Fork(ctx context.Context, id string, req ForkRequest) (*Run, error) {
	children, err := m.ForkMany(ctx, id, req)
	if err != nil {
		return nil, err
	}
	return children[0], nil
}

// ForkMany is Fork for req.Count children (one when absent), all from
// one capture of the source.
//
// It is all or nothing. A child that could not be restored from memory
// is booted from the disk, which is no failure; a child that comes up
// neither way fails the fork, and the children it made before are
// destroyed before it answers: a caller is handed every child it asked
// for, or none, and never a run it was not told of (a fork is not
// idempotent, and a retry after a partial answer would make more). A
// child that could not be destroyed in that rollback is named in the
// error, and is a run like any other, for the caller to destroy.
func (m *Manager) ForkMany(ctx context.Context, id string, req ForkRequest) ([]*Run, error) {
	defer req.Keys.Wipe()
	ttl, err := resolveTTL(req.TTLSec)
	if err != nil {
		return nil, err
	}
	if err := ValidateLabels(req.Labels); err != nil {
		return nil, err
	}
	onExpire := ""
	if req.OnExpire != "" {
		if onExpire, err = ParseOnExpire(req.OnExpire); err != nil {
			return nil, err
		}
	}
	count := req.Count
	if count == 0 {
		count = 1
	}
	if count < 1 || count > MaxForkCount {
		return nil, fmt.Errorf("%w: count must be 1-%d, got %d", ErrBadRequest, MaxForkCount, req.Count)
	}
	if (count > 1 || req.Force) && m.MemoryImages == nil {
		// Without memory images a daemon forks as it always did, one
		// child of an idle source; it says so rather than make one child
		// of N, or 409 a fork it was told to force.
		return nil, fmt.Errorf("%w: count and force need a driver that keeps memory images (--vm-memory-snapshots)", ErrBadRequest)
	}
	custody := m.custody()
	if custody == nil {
		if req.ID != "" || len(req.IDs) > 0 || req.Tenant != "" || req.Keys != nil || req.Bases != nil || req.Expect != nil {
			return nil, fmt.Errorf("%w: key custody is not enabled on this daemon (--remote-kms)", ErrBadRequest)
		}
	}
	if req.Tenant != "" && !ValidTenant(req.Tenant) {
		return nil, fmt.Errorf("%w: tenant %q must match [a-z0-9-]{1,64}", ErrBadRequest, req.Tenant)
	}
	if err := validateBases(req.Bases); err != nil {
		return nil, err
	}
	if err := validateExpect(req.Expect, true, false); err != nil {
		return nil, err
	}
	if req.CheckpointSec != 0 {
		if _, err := m.resolveCheckpointInterval(req.CheckpointSec, 0); err != nil {
			return nil, err
		}
	}

	// Resolve and reserve requested child IDs (and in pushed mode, child hold keys).
	var childIDs []string
	if count == 1 && req.ID != "" {
		childIDs = []string{req.ID}
	} else if len(req.IDs) > 0 {
		if len(req.IDs) != count {
			return nil, fmt.Errorf("%w: ids has %d entries, expected %d", ErrBadRequest, len(req.IDs), count)
		}
		childIDs = req.IDs
	}
	releaseChildIDs, err := m.reserveIDs(childIDs...)
	if err != nil {
		return nil, err
	}
	defer releaseChildIDs()

	var childHoldKeys []PushedKey
	defer func() {
		for i := range childHoldKeys {
			childHoldKeys[i].Raw = ""
		}
	}()
	keyTenant := req.Tenant
	if custody != nil && m.OffHost.Pushed() {
		if len(childIDs) != count {
			if count == 1 {
				return nil, fmt.Errorf("%w: id is required for fork in pushed key-custody mode", ErrBadRequest)
			}
			return nil, fmt.Errorf("%w: ids (%d) are required for fork in pushed key-custody mode", ErrBadRequest, count)
		}
		if req.Keys == nil {
			return nil, fmt.Errorf("%w: keys.hold is required for fork in pushed key-custody mode", ErrBadRequest)
		}
		if count == 1 {
			if req.Keys.Hold == nil {
				return nil, fmt.Errorf("%w: keys.hold is required for fork in pushed key-custody mode", ErrBadRequest)
			}
			childHoldKeys = []PushedKey{*req.Keys.Hold}
		} else {
			if len(req.Keys.Holds) != count {
				return nil, fmt.Errorf("%w: keys.holds must provide %d distinct hold keys (got %d)", ErrBadRequest, count, len(req.Keys.Holds))
			}
			childHoldKeys = append([]PushedKey(nil), req.Keys.Holds...)
		}
		seenKID := make(map[string]bool, len(childHoldKeys))
		for i, hk := range childHoldKeys {
			t, kid, err := validatePushedKeyShape(hk, keyTenant, childIDs[i])
			if err != nil {
				return nil, err
			}
			if keyTenant == "" {
				keyTenant = t
			}
			if seenKID[kid] {
				return nil, fmt.Errorf("%w: each forked child must have its own distinct hold key (duplicate kid %s)", ErrBadRequest, kid)
			}
			seenKID[kid] = true
		}
		if len(req.Keys.Open) > 0 {
			releaseOpen, err := custody.SupplyOpenKeys(keyTenant, id, req.Keys.Open)
			if err != nil {
				return nil, err
			}
			defer releaseOpen()
		}
	} else if custody != nil && req.Keys != nil && req.Keys.HasRaw() {
		return nil, fmt.Errorf("%w: pushed keys are only accepted in pushed mode (--remote-kms pushed)", ErrBadRequest)
	}

	m.mu.Lock()
	_, sourceWasKnown := m.runs[id]
	m.mu.Unlock()
	if custody != nil && m.OffHost.Pushed() && !sourceWasKnown && req.Expect == nil {
		return nil, fmt.Errorf("%w: expect is required to fork a remote run in pushed mode", ErrBadRequest)
	}
	// A source stopped on another daemon is looked up; one this daemon
	// knows is checked against remote storage when that can be reached.
	if _, err := m.refreshRemoteWithExpect(ctx, id, false, false, req.Expect, keyTenant); err != nil {
		return nil, err
	}
	dropTransientSource := func() {
		if sourceWasKnown {
			return
		}
		m.mu.Lock()
		if live, ok := m.runs[id]; ok && live.State == StateStopped {
			delete(m.runs, id)
		}
		m.mu.Unlock()
		m.persist()
	}
	var source *Run
	var image, base string
	fromStopped := false
	forker := m.memoryForker()
	// What a child says of how it was made, with a driver that keeps
	// memory images; the memory the fork saved for its children, if any.
	var made *ForkView
	var forkImage *ForkImage
	source, release, err := m.beginCaptureForCtx(ctx, id, req.Force)
	switch {
	case err == nil && forker != nil:
		if err := checkForkTenant(custody != nil, source.tenant, req.Tenant, keyTenant); err != nil {
			release()
			return nil, err
		}
		// Make room for the fork's memory image by evicting oldest stopped
		// runs' cached memory images if the pool is below its reserve, as
		// Stop does.
		if err := m.makeMemoryRoom(ctx, m.MemoryImages.MemoryNeedsBytes(source.limits.MemoryMB)); err != nil {
			m.log.Error("the pool's space could not be read before a fork memory image was saved", "id", id, "error", err)
		}
		// One pause saves the source's memory beside its disk: the
		// children are restored from the one and fall back to the other.
		image = m.newSnapshotRef()
		var saved ForkSaved
		forkImage, saved, err = forker.SaveForkMemory(ctx, id, source.ContainerID, image)
		var unpin func()
		if err == nil {
			base = source.base
			// Pin both the fork's disk snapshot and any inherited remote
			// base before releasing the source so a concurrent delete of
			// an earlier child (for count > 1) or of the source cannot
			// remove them while later children are still starting.
			unpin = m.pin(image, base)
		}
		release()
		if err != nil {
			return nil, err
		}
		defer unpin()
		pauseMs := saved.Pause.Milliseconds()
		made = &ForkView{ParentPauseMs: &pauseMs, Error: saved.Note}
		if forkImage != nil {
			// Held until every child has been made; each child restored
			// from it holds it for as long as it lives.
			defer forker.ReleaseFork(context.WithoutCancel(ctx), forkImage)
		}
		m.log.Info("fork saved its source", "from", id, "memory", forkImage != nil, "parentPause", saved.Pause.String(), "seal", saved.Seal.String(), "memoryWhy", saved.Note)
	case err == nil:
		if err := checkForkTenant(custody != nil, source.tenant, req.Tenant, keyTenant); err != nil {
			release()
			return nil, err
		}
		// Capture exclusivity covers the capture only: the source goes
		// back to work while the child boots.
		image, err = m.capture(ctx, source)
		var unpin func()
		if err == nil {
			// What the source's next upload would be sent against, the
			// child's first can be too.
			base = source.base
			unpin = m.pin(image, base)
		}
		release()
		if err != nil {
			return nil, err
		}
		defer unpin()
	case errors.Is(err, ErrStopped):
		// Held across the child's boot, so the source cannot be resumed
		// or deleted (and its snapshot with it) underneath the child.
		source, release, err = m.beginStopped(id)
		if errors.Is(err, ErrRunning) {
			// Resumed between the two looks.
			return nil, ErrBusy
		}
		if err != nil {
			return nil, err
		}
		defer release()
		if err := checkForkTenant(custody != nil, source.tenant, req.Tenant, keyTenant); err != nil {
			dropTransientSource()
			return nil, err
		}
		image = source.snapshot
		fromStopped = true
		ensureOpts := EnsureOptions{
			Tenant:    source.tenant,
			Run:       id,
			Bases:     req.Bases,
			LegacyRun: legacyRunOf(req.Expect, id),
		}
		if ensureOpts.Tenant == "" && custody != nil {
			ensureOpts.Tenant = keyTenant
		}
		if req.Expect != nil {
			ensureOpts.ExpectKID = req.Expect.KID
		}
		// The child registers the image (below), so the fetch's
		// materialization is the child's from the start.
		if _, _, err := m.ensureLocalFor(ctx, image, ensureOpts); err != nil {
			dropTransientSource()
			return nil, err
		}
		if source.Remote != nil && !source.Remote.Local {
			// The snapshot is on this host now, fetched for the child.
			m.mu.Lock()
			if live, ok := m.runs[id]; ok && live.Remote != nil {
				state := *live.Remote
				state.Local = true
				live.Remote = &state
			}
			m.mu.Unlock()
		}
		if source.Remote != nil && source.Remote.State == RemoteDurable {
			base = image
		}
		if forker != nil {
			made = &ForkView{Error: "the source is stopped: a fork from memory is of a running run"}
		}
	default:
		return nil, err
	}

	children := make([]*Run, 0, count)
	for n := range count {
		var cid string
		if len(childIDs) > n {
			cid = childIDs[n]
		}
		var childKey *PushedKey
		if len(childHoldKeys) > n {
			k := childHoldKeys[n]
			childKey = &k
		}
		created, err := m.forkChild(ctx, id, source, image, base, req, onExpire, ttl, forkImage, made, fromStopped, cid, childKey)
		if err == nil {
			children = append(children, created)
			continue
		}
		if count == 1 {
			return nil, err
		}
		// All or nothing: the children made so far go.
		var left []string
		for _, child := range children {
			attempt, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			if destroyErr := m.destroyIf(attempt, child.ID, nil); destroyErr != nil && !errors.Is(destroyErr, ErrNotFound) {
				left = append(left, child.ID)
				m.log.Error("a fork's child could not be destroyed after a sibling failed; it is left for its caller", "id", child.ID, "from", id, "error", destroyErr)
			}
			cancel()
		}
		if len(left) > 0 {
			return nil, fmt.Errorf("fork of %s: child %d of %d did not come up, and %d of the %d made before it could not be destroyed (%s): %w", id, n+1, count, len(left), len(children), strings.Join(left, ", "), err)
		}
		if len(children) == 0 {
			return nil, fmt.Errorf("fork of %s: child %d of %d did not come up: %w", id, n+1, count, err)
		}
		return nil, fmt.Errorf("fork of %s: child %d of %d did not come up, and the %d made before it were destroyed: %w", id, n+1, count, len(children), err)
	}
	return children, nil
}

func checkForkTenant(custodyOn bool, sourceTenant, reqTenant, keyTenant string) error {
	if !custodyOn {
		return nil
	}
	effective := sourceTenant
	if effective == "" {
		effective = DefaultTenant
	}
	if reqTenant != "" && reqTenant != effective {
		return fmt.Errorf("%w: cannot fork run of tenant %s into tenant %s", ErrBadRequest, effective, reqTenant)
	}
	if keyTenant != "" && keyTenant != effective {
		return fmt.Errorf("%w: fork hold key tenant %s does not match source run tenant %s", ErrBadRequest, keyTenant, effective)
	}
	return nil
}

// forkChild makes one child of a fork of id: its record (and, with
// remote storage, its first remote record and hold key, before it
// boots), then its VM, from forkImage when the fork saved one and from
// the snapshot image otherwise. made is what it says of how it was made,
// nil without memory images.
func (m *Manager) forkChild(ctx context.Context, id string, source *Run, image, base string, req ForkRequest, onExpire string, ttl time.Duration, forkImage *ForkImage, made *ForkView, fromStopped bool, requestedID string, childHoldKey *PushedKey) (*Run, error) {
	now := m.now()
	custody := m.custody()
	childTenant := ""
	var childBases map[string]string
	if custody != nil {
		childTenant = source.tenant
		if childTenant == "" {
			childTenant = DefaultTenant
		}
		if req.Bases != nil {
			childBases = cloneBases(req.Bases)
		} else {
			childBases = cloneBases(source.remoteBases)
		}
	}
	child := &Run{
		// Lineage, not the capture: the child is the same image's run.
		Image:      source.Image,
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
		Labels:     source.Labels,
		OnExpire:   source.OnExpire,
		ForkedFrom: id,
		// The volume is a copy of the source's, so what the source's
		// warm state says about it holds for the child.
		Warm: source.Warm,
		// The child's container is created from image. A capture made
		// for this fork is the child's alone; a stopped source's
		// snapshot is shared, and goes when both have let go.
		images:      []string{image},
		tenant:      childTenant,
		remoteBases: childBases,
	}
	if made != nil {
		view := *made
		child.forkView = &view
	}
	if req.Labels != nil {
		child.Labels = maps.Clone(req.Labels)
	}
	if onExpire != "" {
		child.OnExpire = onExpire
	}
	if cpInterval, err := m.resolveCheckpointInterval(req.CheckpointSec, source.checkpointInterval); err != nil {
		return nil, err
	} else if cpInterval > 0 {
		child.checkpointInterval = cpInterval
		child.nextCheckpointAt = now.Add(cpInterval)
	}
	childID := NewULID(now)
	if requestedID != "" {
		childID = requestedID
	}
	if childHoldKey != nil && custody != nil {
		kid, wrapped, err := custody.PutHoldKey(childTenant, childID, *childHoldKey)
		if err != nil {
			return nil, err
		}
		child.remoteKey = wrapped
		child.remoteKID = kid
	}
	if m.OffHost != nil {
		// From its record until it is in the registry (or given up) the
		// child is a run remote storage lists and this daemon does not:
		// exactly what a run lost to a crash looks like. A sync in that
		// window is told otherwise.
		m.mu.Lock()
		m.forking[childID] = struct{}{}
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.forking, childID)
			m.mu.Unlock()
		}()
	}
	if m.OffHost != nil && base != "" {
		// The child's first upload will build on a snapshot that is in
		// remote storage for some other run's sake. A record of the
		// child, written before it boots, is what keeps that snapshot
		// from being collected when the other run lets go of it. If the
		// record cannot be written the child simply builds on nothing.
		key, err := m.OffHost.Advance(ctx, RemoteRecord{Run: childID, Generation: 1, State: RecordForked, Snapshot: base, Tenant: childTenant, Key: child.remoteKey})
		written := err == nil
		has := false
		if err == nil {
			has, err = m.OffHost.HasRemote(ctx, base)
		}
		if written {
			// The record is written: the child has one from here on,
			// whatever becomes of the base.
			child.remoteGen, child.remoteHeld, child.remoteKey = 1, true, key
			if child.remoteKID == "" {
				child.remoteKID = kidFromWrapped(key)
			}
		}
		if err != nil || !has {
			m.log.Warn("fork will upload in full: its source's snapshot could not be kept as a base", "from", id, "error", err)
		} else {
			child.base = base
		}
	}
	created, err := m.launch(ctx, bootRequest{
		id:         childID,
		image:      image,
		env:        source.env,
		network:    source.Network,
		extra:      source.egressAllow,
		limits:     source.limits,
		user:       source.User,
		warm:       source.warmReq,
		fork:       forkImage,
		forkParent: id,
	}, child)
	// The registry file lists the image under the child (or under the
	// rollback record of a child whose container could not be removed).
	m.persist()
	if err != nil {
		if child.remoteGen > 0 {
			// The child never ran; its record must not outlive it.
			m.releaseImages([]string{child.base})
			m.remoteGone(ctx, &Run{ID: childID, remoteGen: child.remoteGen, tenant: childTenant})
		}
		if childHoldKey != nil {
			m.mu.Lock()
			_, tracked := m.runs[childID]
			m.mu.Unlock()
			if !tracked {
				m.eraseHoldKey(childID, child.remoteKID)
			}
		}
		return nil, err
	}
	if created.Fork != nil {
		attrs := []any{"id", created.ID, "from", id, "sourceStopped", fromStopped, "image", image, "expiresAt", created.ExpiresAt,
			"forkFrom", created.Fork.From, "memoryWhy", created.Fork.Error}
		if created.Fork.ParentPauseMs != nil {
			attrs = append(attrs, "parentPauseMs", *created.Fork.ParentPauseMs)
		}
		m.log.Info("run forked", attrs...)
	} else {
		m.log.Info("run forked", "id", created.ID, "from", id, "sourceStopped", fromStopped, "image", image, "expiresAt", created.ExpiresAt)
	}
	return created, nil
}

// destroyStopped deletes a stopped run: the record and its snapshot. The
// caller has set removing. The snapshot delete is best effort — a record
// that could never be deleted because its image was already gone would
// be worse than a logged leak.
func (m *Manager) destroyStopped(ctx context.Context, current *Run) error {
	m.evictPaused(ctx, current.ID)
	if err := m.clearLeftover(ctx, current); err != nil {
		m.mu.Lock()
		if live, ok := m.runs[current.ID]; ok {
			live.removing = false
		}
		m.mu.Unlock()
		return err
	}
	notSuperseded := current.Remote == nil || current.Remote.State != RemoteSuperseded
	if m.OffHost != nil && current.remoteGen == 0 && notSuperseded {
		// A first record whose write was tried may be in remote storage
		// with its answer lost: find it, or the run, destroyed here,
		// stays there for any daemon to adopt and resume.
		m.mu.Lock()
		unconfirmed := false
		if live, ok := m.runs[current.ID]; ok {
			unconfirmed = unconfirmedPublishLocked(live)
		}
		m.mu.Unlock()
		if unconfirmed {
			fail := func(err error) error {
				m.mu.Lock()
				if live, ok := m.runs[current.ID]; ok {
					live.removing = false
				}
				m.mu.Unlock()
				return fmt.Errorf("stopped run %s not deleted: %w", current.ID, err)
			}
			latest, err := m.remoteLatest(ctx, current.ID)
			switch {
			case errors.Is(err, ErrNotFound):
				// Never landed: nothing there to destroy.
			case err != nil:
				return fail(remoteErr(err))
			case !latest.Mine && latest.State == RecordStopped:
				// Another daemon adopted the record and stopped the run
				// again: it is the run, at rest, for any daemon to adopt.
				// Destroyed there, with the conditional write a resume
				// claims it with, so a daemon taking it now wins instead.
				current.remoteGen = latest.Generation
			case !latest.Mine:
				// Another daemon runs the run (or destroyed it): this copy
				// was never the run that moved on. It goes here, as a
				// superseded copy does, and the run there is left alone.
				m.log.Warn("a stopped run's unconfirmed copy is deleted here only: another daemon has the run", "id", current.ID, "owner", latest.Owner, "generation", latest.Generation, "state", latest.State)
				notSuperseded = false
			case latest.State == RecordRunning:
				// A periodic checkpoint wrote our own running record with a
				// lost reply before the run stopped, and the stop's own
				// publish has not landed yet. Adopt its generation so the
				// tombstone supersedes it cleanly.
				current.remoteGen = latest.Generation
			case latest.State == RecordDestroyed:
				// Already tombstoned in remote storage.
				notSuperseded = false
			default:
				generation, err := m.adoptUnconfirmed(ctx, current.ID, current.snapshot)
				if err != nil {
					return fail(err)
				}
				current.remoteGen = generation
			}
		}
	}
	if m.OffHost != nil && current.remoteGen > 0 && notSuperseded {
		// A stopped run that is in remote storage is destroyed there
		// first, with the same write a resume claims it with: a run
		// another daemon resumed a moment ago is not deleted from under
		// it. Storage that cannot be reached fails the delete (the
		// reaper tries again): the run would otherwise still exist
		// there, for any daemon to resume.
		_, err := m.OffHost.Advance(ctx, RemoteRecord{Run: current.ID, Generation: current.remoteGen + 1, State: RecordDestroyed, Tenant: current.tenant})
		if err != nil {
			m.mu.Lock()
			if live, ok := m.runs[current.ID]; ok {
				live.removing = false
			}
			m.mu.Unlock()
			if errors.Is(err, ErrRemoteConflict) {
				// See what it became; that may well drop it here.
				_ = m.reconcileRun(ctx, current.ID, false)
			}
			return fmt.Errorf("stopped run %s not deleted: %w", current.ID, remoteErr(err))
		}
	}
	m.mu.Lock()
	delete(m.runs, current.ID)
	m.mu.Unlock()
	m.execLog.dropRun(current.ID)
	m.eraseHoldKey(current.ID, current.remoteKID)
	m.releaseImages([]string{current.snapshot, current.base})
	m.releaseMemory(current.memory)
	m.persist()
	m.log.Info("stopped run deleted", "id", current.ID, "snapshot", current.snapshot)
	return nil
}

// clearLeftover removes the container a failed resume left behind, and
// then the volume it was still mounting. The caller holds the run's
// exclusivity (or has set removing).
func (m *Manager) clearLeftover(ctx context.Context, current *Run) error {
	if current.leftover == "" {
		return nil
	}
	attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := m.runtime.Remove(attempt, current.leftover); err != nil {
		return fmt.Errorf("run %s: container from a failed resume not removed: %w", current.ID, err)
	}
	if current.warmReq != nil && m.Cache != nil {
		m.Cache.Release(current.ID)
	}
	m.mu.Lock()
	if live, ok := m.runs[current.ID]; ok {
		live.leftover = ""
	}
	m.mu.Unlock()
	return nil
}

// retryLeftover is the reaper's attempt at clearLeftover.
func (m *Manager) retryLeftover(ctx context.Context, id string) {
	current, release, err := m.beginStopped(id)
	if err != nil {
		return
	}
	defer release()
	if err := m.clearLeftover(ctx, current); err != nil {
		m.log.Error("leftover container removal failed; retrying next tick", "id", id, "error", err)
	}
}

// imageHolderLocked returns the ID of a run that holds ref — as its stop
// snapshot or as an image its container was created from — skipping the
// run named except. "" when nobody does. Caller holds Manager.mu.
func (m *Manager) imageHolderLocked(ref, except string) string {
	for id, run := range m.runs {
		if id == except {
			continue
		}
		if run.snapshot == ref || run.base == ref || slices.Contains(run.images, ref) || slices.Contains(run.checkpoints, ref) {
			return id
		}
	}
	return ""
}

func (m *Manager) imageHolder(ref string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.imageHolderLocked(ref, "")
}

// releaseImages deletes each ref no run holds any more. Call it after the
// releasing run has dropped the refs from its own record. Best effort and
// logged: a failed delete leaks an image, it does not fail the operation
// that no longer needs it.
func (m *Manager) releaseImages(refs []string) {
	for _, ref := range refs {
		if ref == "" {
			continue
		}
		m.mu.Lock()
		held := m.imageHolderLocked(ref, "") != ""
		pinned := !held && m.pins[ref] > 0
		if pinned {
			// An upload that holds no run still reads it: released when
			// that ends (pin).
			m.releaseOwed[ref] = true
		}
		m.mu.Unlock()
		if held || pinned {
			continue
		}
		m.removeImage(ref)
	}
}

func (m *Manager) removeImage(ref string) {
	if m.OffHost != nil {
		// A snapshot whose local copy was dropped, or that was never
		// fetched, has nothing here to delete.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		has, err := m.OffHost.HasLocal(ctx, ref)
		cancel()
		if err == nil && !has {
			return
		}
	}
	if err := m.tryRemoveImage(ref); err != nil {
		m.log.Error("snapshot image not deleted; remove it by hand", "image", ref, "error", err)
		return
	}
	m.log.Info("snapshot deleted", "image", ref)
}

// tryRemoveImage runs under its own deadline: the request that made the
// image unneeded may already be cancelled.
func (m *Manager) tryRemoveImage(ref string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return m.runtime.RemoveImage(ctx, ref)
}

// Capacity is the registry's load: how many runs are in each state and
// what the running ones are entitled to.
type Capacity struct {
	Running int
	Stopped int
	// StoppedRemote is how many of the stopped runs have no copy of
	// their snapshot on this host: they cost it nothing, and a resume
	// fetches the snapshot first. With key custody in pushed mode it
	// also counts the stopped runs remote storage has that this daemon
	// has no record of at all (it adopts none; SyncRemote reads their
	// state from their records' public sections), which are not among
	// Stopped.
	StoppedRemote int
	CPUs          float64
	MemoryMB      int
	// WarmPool is the driver's warm pool, nil when it has none. Its VMs
	// are in CPUs and MemoryMB: they hold that memory whether or not a
	// run has claimed them yet.
	WarmPool []WarmPoolSize
}

// Capacity sums the limits of every running run, and of every machine a
// warm pool holds. Limits are ceilings, not measurements: this is what is
// promised, not what is in use.
func (m *Manager) Capacity() Capacity {
	var c Capacity
	if reporter, ok := m.runtime.(WarmPoolReporter); ok {
		c.WarmPool = reporter.WarmPool()
		for _, size := range c.WarmPool {
			held := size.Ready + size.Booting
			c.CPUs += float64(held * size.CPUs)
			c.MemoryMB += held * size.MemoryMB
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, run := range m.runs {
		if run.State == StateStopped {
			c.Stopped++
			if run.Remote != nil && !run.Remote.Local {
				c.StoppedRemote++
			}
			continue
		}
		c.Running++
		c.CPUs += run.limits.CPUs
		c.MemoryMB += run.limits.MemoryMB
	}
	for id := range m.remoteStopped {
		if _, held := m.runs[id]; !held {
			c.StoppedRemote++
		}
	}
	return c
}
