package offhost

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/s3"
)

// Re-keying, legacy v1->v2 migration, and hold-key blob re-wrapping (§5 & §7).
//
// Re-keying is a chunk-level transcode into a new upload attempt, the manifest
// swapped by a conditional write (If-Match): no pool, no zfs; chain and
// snapshot IDs stay unchanged. Both re-key and re-wrap require a store with
// conditional creates (If-None-Match) AND conditional overwrites (If-Match).

// ErrConditionalRequired is returned when re-key or re-wrap is attempted on
// remote storage that does not honour both If-None-Match and If-Match on PUT.
var ErrConditionalRequired = errors.New("re-key and re-wrap require remote storage with If-None-Match and If-Match on PUT")

// Status values returned by RekeySnapshot.
const (
	RekeyDone       = "rekeyed"
	RekeyAlready    = "already"
	RekeyPending    = "pending"
	RekeyConflicted = "conflicted"
)

// RekeySnapshotRequest governs one snapshot re-key (§5 steps 1-7).
type RekeySnapshotRequest struct {
	// ID is the snapshot ID to re-key (never a base image).
	ID string
	// NewHold is the replacement hold key to seal the snapshot (and its
	// stopped record, if any) under. In local mode it may be nil, in which
	// case the KeySource mints a fresh hold key.
	NewHold *HoldKey
	// Tenant is the target tenant when migrating a legacy v1 snapshot
	// (defaults to DefaultTenant when empty). For v2 snapshots tenant is
	// immutable and must match the manifest when supplied.
	Tenant string
	// Legacy permits reading a v1 snapshot/record for legacy migration.
	Legacy bool
	// Bases optionally supplies Cloud's blessed base image stream SHA-256
	// hashes (base-<guid> -> hex sha256) to cross-check base parents during
	// legacy v1->v2 migration. Restore always verifies blessed bases too.
	Bases map[string]string
	// Grace is the GC grace used to pace pin refreshes (every grace/2).
	// Defaults to MinGCGrace when <= 0.
	Grace time.Duration
	// StepHook, when non-nil (tests only), is called at steps 1..7 of §5
	// so crash and concurrency tests can inject failures or races cleanly.
	StepHook func(step int) error
}

// RekeySnapshotResult describes the outcome of one snapshot re-key.
type RekeySnapshotResult struct {
	Snapshot         string `json:"snapshot"`
	Run              string `json:"run,omitempty"`
	Tenant           string `json:"tenant,omitempty"`
	Status           string `json:"status"`
	OldKID           string `json:"oldKid,omitempty"`
	NewKID           string `json:"newKid,omitempty"`
	NewWrapped       string `json:"-"`
	OldAttempt       string `json:"oldAttempt,omitempty"`
	NewAttempt       string `json:"newAttempt,omitempty"`
	RecordGeneration uint64 `json:"recordGeneration,omitempty"`
	OldKeysRemaining int    `json:"oldKeysRemaining"`
	Reason           string `json:"reason,omitempty"`
	// Pair is the other object of the stop this snapshot is half of, when
	// the pass had to do with it; PairRemaining is what it left under the
	// old key, for whatever reason. Left is an object of the stop the pass
	// left because it cannot be used, the pair or the snapshot itself,
	// and LeftRemaining what it leaves under the old key.
	Pair          string `json:"pair,omitempty"`
	PairRemaining int    `json:"pairRemaining,omitempty"`
	Left          string `json:"left,omitempty"`
	LeftRemaining int    `json:"leftRemaining,omitempty"`
	// RecordRemaining is what the stop's record left under the old key.
	RecordRemaining int `json:"recordRemaining,omitempty"`
	// pairLegacy says the pair is a v1 snapshot (LegacyRemaining).
	pairLegacy bool
}

// RekeyBulkOptions selects snapshots for a bulk re-key or legacy migration pass.
type RekeyBulkOptions struct {
	// Legacy migrates every v1 non-base snapshot and stopped record to v2.
	Legacy bool
	// Tenants maps run ID -> tenant for legacy migration (defaults to
	// DefaultTenant for runs not listed).
	Tenants map[string]string
	// Snapshots explicitly names snapshot IDs to re-key.
	Snapshots []string
	// KIDs re-keys every v2 snapshot (and its stopped record) currently under
	// any of these hold key IDs.
	KIDs []string
	// Tenant re-keys every v2 snapshot (and stopped record) of this tenant.
	Tenant string
	// NewKeys supplies replacement hold keys in pushed mode, looked up by
	// snapshot ID first and then by run ID.
	NewKeys map[string]HoldKey
	// Bases optionally supplies Cloud's blessed base image stream SHA-256
	// hashes to cross-check base parents during legacy v1->v2 migration.
	Bases map[string]string
	// Grace is the GC grace used for pin refresh cadence.
	Grace time.Duration
}

// RekeyBulkStats summarizes a bulk re-key or legacy migration pass.
type RekeyBulkStats struct {
	Rekeyed          int `json:"rekeyed"`
	Already          int `json:"already"`
	Pending          int `json:"pending"`
	Conflicted       int `json:"conflicted"`
	RecordsRewritten int `json:"recordsRewritten"`
	LegacyRemaining  int `json:"legacyRemaining"`
	OldKeysRemaining int `json:"oldKeysRemaining"`
	// Unusable is how many objects of the pass cannot be used (not whole,
	// or failing verification): each is left where it is, and is counted
	// once under OldKeysRemaining while its manifest stands.
	Unusable int                   `json:"unusable"`
	Reasons  []string              `json:"reasons"`
	Results  []RekeySnapshotResult `json:"results"`
}

// RewrapOptions governs a hold-key re-wrap pass (rotate in "rewrap" mode).
type RewrapOptions struct {
	// Rewrapped maps old wrapped blob (or kid) -> new wrapped blob under the
	// new TK version in pushed mode. Ignored in local mode (LocalKeySource
	// re-wraps directly to its current version).
	Rewrapped map[string]string
	// RetireTKVersions optionally lists old TK versions being retired in
	// pushed mode: any remaining blob under one of these versions that was
	// not rewritten increments OldKeysRemaining.
	RetireTKVersions []int
	Daemon           string
	Unfenced         bool
}

// RewrapStats summarizes a hold-key re-wrap pass.
type RewrapStats struct {
	Manifests         int      `json:"manifestsRewrapped"`
	ManifestsCurrent  int      `json:"manifestsCurrent"`
	ManifestsSkipped  int      `json:"manifestsSkipped"`
	Records           int      `json:"recordsRewrapped"`
	RecordsCurrent    int      `json:"recordsCurrent"`
	RecordsRunning    int      `json:"recordsRunning"`
	RecordsConflicted int      `json:"recordsConflicted"`
	RecordsNeedKey    int      `json:"recordsNeedKey,omitempty"`
	OldKeysRemaining  int      `json:"oldKeysRemaining"`
	Reasons           []string `json:"reasons"`
}

func (s *Store) requireRekeySupport() error {
	if !s.v2() {
		return errors.New("offhost: re-key and re-wrap require key custody (--remote-kms local or pushed)")
	}
	if !s.conditional || !s.conditionalPutMatch {
		return ErrConditionalRequired
	}
	return nil
}

type rekeyLockEntry struct {
	mu   sync.Mutex
	refs int
}

func (s *Store) lockRekey(id string) func() {
	s.rekeyMu.Lock()
	if s.rekeyLocks == nil {
		s.rekeyLocks = map[string]*rekeyLockEntry{}
	}
	entry := s.rekeyLocks[id]
	if entry == nil {
		entry = &rekeyLockEntry{}
		s.rekeyLocks[id] = entry
	}
	entry.refs++
	s.rekeyMu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.rekeyMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.rekeyLocks[id] == entry {
			delete(s.rekeyLocks, id)
		}
		s.rekeyMu.Unlock()
	}
}

// RekeySnapshot executes the 7-step chunk-level transcode and manifest swap of
// design §5 for one snapshot.
//
// The disk snapshot and the memory image of one stop are re-keyed
// together, whichever of the two is asked for (movePair), and the stop's
// record last, once both are under the new key.
func (s *Store) RekeySnapshot(ctx context.Context, req RekeySnapshotRequest) (RekeySnapshotResult, error) {
	keys := &rekeyKeys{}
	defer keys.zero()
	res, err := s.rekeySnapshot(ctx, req, false, keys)
	if err == nil && res.Status == RekeyConflicted {
		// Another pass changed the asked-for snapshot as this one read it,
		// by then possibly after its pair moved under this key: one more
		// whole pass, from where everything stands now, or the stop would
		// rest with its two objects under two keys. When that one fails,
		// the conflict stands as the answer, as for any conflict, and why
		// it failed is said with it.
		again, againErr := s.rekeySnapshot(ctx, req, false, keys)
		if againErr == nil {
			res = again
		} else {
			res.Reason += "; one more pass, from where everything stood then, failed: " + againErr.Error()
		}
	}
	return res, err
}

// rekeyKeys is what one call of RekeySnapshot mints. It is held across the
// whole call, a conflict's second pass included, so that a call that mints
// its key mints one.
type rekeyKeys struct{ minted *HoldKey }

func (k *rekeyKeys) zero() {
	if k.minted != nil {
		k.minted.Zero()
	}
}

// rekeySnapshot is RekeySnapshot; ofPair says this pass is the other
// object of a stop's pair, made by the pass that was asked for, and so
// moves nothing further and touches no record.
func (s *Store) rekeySnapshot(ctx context.Context, req RekeySnapshotRequest, ofPair bool, keys *rekeyKeys) (RekeySnapshotResult, error) {
	if err := s.requireRekeySupport(); err != nil {
		return RekeySnapshotResult{}, err
	}
	id := req.ID
	if !validID(id) || IsBaseID(id) {
		return RekeySnapshotResult{}, fmt.Errorf("%w: %q is not a re-keyable tenant snapshot ID", ErrCorrupt, id)
	}
	// The asked-for object and the other half of its pair are locked
	// together, in one order whichever is asked for: two passes each
	// holding one of a pair and wanting the other would wait for each
	// other for ever. A pass that is the other half holds both already.
	var unlock func()
	var lockedPair string
	if ofPair {
		unlock = func() {}
	} else {
		lockedPair = s.pairOf(ctx, id, req.Legacy)
		unlock = s.lockRekeyPair(id, lockedPair)
	}
	defer unlock()
	grace := req.Grace
	if grace <= 0 {
		grace = MinGCGrace
	}
	pinEvery := grace / 2
	if pinEvery <= 0 {
		pinEvery = time.Second
	}
	hook := func(step int) error {
		if ofPair || req.StepHook == nil {
			return nil
		}
		return req.StepHook(step)
	}

	// Step 1: pin before reading; refuse if a condemned copy stands.
	if err := s.Pin(ctx, id); err != nil {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: pin: %w", id, err)
	}
	lastPin := s.now()
	if err := hook(1); err != nil {
		return RekeySnapshotResult{}, err
	}
	if _, err := s.objects.Get(ctx, s.condemnedKey(id), maxSmallObject); err == nil {
		return RekeySnapshotResult{
			Snapshot:         id,
			Status:           RekeyPending,
			OldKeysRemaining: 1,
			Reason:           "snapshot has a pending condemnation",
		}, nil
	} else if !errors.Is(err, s3.ErrNotFound) {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: condemned check: %w", id, err)
	}

	raw, etag, err := s.objects.GetWithETag(ctx, s.manifestKey(id), maxSmallObject)
	if errors.Is(err, s3.ErrNotFound) {
		return RekeySnapshotResult{}, fmt.Errorf("%w: %s", ErrNoSnapshot, id)
	}
	if err != nil {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: read manifest: %w", id, err)
	}
	if etag == "" {
		return RekeySnapshotResult{}, fmt.Errorf("%w: manifest %s read returned no ETag", ErrConditionalRequired, id)
	}

	version, err := InspectEnvelopeVersion(raw)
	if err != nil {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: %w", id, err)
	}

	var (
		manifest   *Manifest
		tenant     string
		oldKID     string
		oldKeys    streamKeys
		oldHold    HoldKey
		hasOldHold bool
		oldV1Key   Key
		hasOldV1   bool
	)
	defer func() {
		if hasOldHold {
			oldHold.Zero()
		}
		if hasOldV1 {
			clear(oldV1Key.raw)
		}
	}()

	switch version {
	case EnvelopeVersionV2:
		opened, err := OpenPublicV2(s.keys, kindManifest, id, raw)
		if err != nil {
			return RekeySnapshotResult{}, fmt.Errorf("rekey %s: %w", id, err)
		}
		manifest = manifestOfPublic(&opened)
		tenant = manifest.Tenant
		if req.Tenant != "" && req.Tenant != tenant {
			return RekeySnapshotResult{}, fmt.Errorf("%w: snapshot %s belongs to tenant %s, not %s", ErrCorrupt, id, tenant, req.Tenant)
		}
		if req.NewHold != nil {
			if req.NewHold.Tenant != tenant || req.NewHold.Run != manifest.Run {
				return RekeySnapshotResult{}, fmt.Errorf("%w: replacement hold key is for tenant %s run %s, snapshot %s is tenant %s run %s",
					ErrCorrupt, req.NewHold.Tenant, req.NewHold.Run, id, tenant, manifest.Run)
			}
			if manifest.KID == req.NewHold.KID {
				// Authenticate the sealed section under req.NewHold before
				// claiming the snapshot is already re-keyed (an attacker with
				// FMK alone could otherwise forge the public KID).
				if err := manifest.openSealed(*req.NewHold); err != nil {
					return RekeySnapshotResult{}, fmt.Errorf("rekey %s: verify sealed manifest under replacement key: %w", id, err)
				}
				if err := s.checkChunks(ctx, manifest); err != nil {
					return RekeySnapshotResult{}, fmt.Errorf("rekey %s: verify current attempt: %w", id, err)
				}
				res := RekeySnapshotResult{
					Snapshot:   id,
					Run:        manifest.Run,
					Tenant:     tenant,
					Status:     RekeyAlready,
					OldKID:     manifest.KID,
					NewKID:     req.NewHold.KID,
					NewWrapped: req.NewHold.Wrapped,
					OldAttempt: manifest.Attempt,
					NewAttempt: manifest.Attempt,
				}
				// Report any leftover attempts read-only without deleting them:
				// another host may have a concurrent re-key in flight, so
				// Collect's aged sweep is responsible for reclaiming leftovers.
				leftover := map[string]bool{}
				snapDir := s.prefix + "snap/" + id + "/"
				if wErr := s.objects.Walk(ctx, snapDir, func(obj s3.Object) error {
					rest, ok := strings.CutPrefix(obj.Key, snapDir)
					if !ok {
						return nil
					}
					if att, idx, ok := strings.Cut(rest, "/"); ok && validAttempt(att) && validIndex(idx) && att != manifest.Attempt {
						leftover[att] = true
					}
					return nil
				}); wErr != nil {
					return RekeySnapshotResult{}, fmt.Errorf("rekey %s: list leftover attempts: %w", id, wErr)
				}
				if len(leftover) > 0 {
					res.OldKeysRemaining += len(leftover)
					res.Reason = "leftover upload attempt awaiting garbage collection"
				}
				// The other half of the stop first (one under the new key
				// already may have got there without it, a pass cut short),
				// then the record, only once both halves are under the new key.
				pair, other, rem, reason, pErr := s.movePair(ctx, req, manifest, id, tenant, req.NewHold, ofPair, lockedPair, keys)
				if pErr != nil {
					return RekeySnapshotResult{}, pErr
				}
				res.Pair, res.PairRemaining = other, rem
				if pair == pairUnusable {
					res.Left, res.LeftRemaining = other, rem
				}
				res.OldKeysRemaining += rem
				if res.Reason == "" {
					res.Reason = reason
				}
				if pair == pairPending || (pair == pairUnusable && rem > 0) {
					res.Status = RekeyPending
				}
				if !ofPair && pair != pairPending && (manifest.Purpose == PurposeStop || manifest.Purpose == PurposeMemory) && manifest.Run != "" {
					gen, rem, reason, rewrote, rErr := s.rekeyRunStoppedRecord(ctx, manifest.Run, id, tenant, nil, req.NewHold, req.Legacy)
					if rErr != nil {
						return RekeySnapshotResult{}, rErr
					}
					if rewrote {
						res.RecordGeneration = gen
					}
					res.RecordRemaining = rem
					res.OldKeysRemaining += rem
					if res.Reason == "" {
						res.Reason = reason
					}
				}
				return res, nil
			}
		}
		oldHold, err = s.source().Unwrap(manifest.Tenant, manifest.Run, manifest.WrappedKey)
		if err != nil {
			return RekeySnapshotResult{}, err
		}
		hasOldHold = true
		if err := manifest.openSealed(oldHold); err != nil {
			return RekeySnapshotResult{}, fmt.Errorf("rekey %s: open sealed manifest: %w", id, err)
		}
		oldKID = manifest.KID
		oldKeys = holdKey{s, &oldHold}

	case envelopeVersion:
		if !req.Legacy {
			return RekeySnapshotResult{}, fmt.Errorf("%w: snapshot %s is v1 and legacy migration was not requested", ErrV1Refused, id)
		}
		doc, v1Key, err := OpenV1IfAllowed(s.keys, kindManifest, id, raw, V1ReadPolicy{AllowLegacyRead: true})
		if err != nil {
			return RekeySnapshotResult{}, fmt.Errorf("rekey %s: %w", id, err)
		}
		var m Manifest
		if err := json.Unmarshal(doc, &m); err != nil || m.ID != id || !validAttempt(m.Attempt) || len(m.Chunks) == 0 {
			return RekeySnapshotResult{}, fmt.Errorf("%w: v1 manifest %s is malformed", ErrCorrupt, id)
		}
		if m.Purpose == PurposeBase {
			return RekeySnapshotResult{}, fmt.Errorf("%w: base image %s stays under FMK", ErrCorrupt, id)
		}
		if m.Run == "" {
			m.Run = v1Key.Owner
		}
		tenant = req.Tenant
		if tenant == "" {
			tenant = DefaultTenant
		}
		if !ValidTenant(tenant) {
			return RekeySnapshotResult{}, fmt.Errorf("%w: invalid tenant %q", ErrCorrupt, tenant)
		}
		if m.Parent != "" {
			parentSHA, err := s.parentStreamSHAForMigration(ctx, m.Parent, req.Bases)
			if err != nil {
				return RekeySnapshotResult{}, fmt.Errorf("rekey %s: parent %s stream hash: %w", id, m.Parent, err)
			}
			m.ParentStreamSHA256 = parentSHA
		}
		manifest = &m
		oldKID = LegacyKID
		oldV1Key = v1Key
		hasOldV1 = true
		oldKeys = dataKey{v1Key}

	default:
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: unsupported envelope version %d", id, version)
	}

	var newHold *HoldKey
	if req.NewHold != nil {
		if req.NewHold.Tenant != tenant || req.NewHold.Run != manifest.Run {
			return RekeySnapshotResult{}, fmt.Errorf("%w: replacement hold key is for tenant %s run %s, snapshot %s is tenant %s run %s",
				ErrCorrupt, req.NewHold.Tenant, req.NewHold.Run, id, tenant, manifest.Run)
		}
		newHold = req.NewHold
	} else if keys.minted != nil {
		newHold = keys.minted
	} else {
		minted, err := s.source().Mint(tenant, manifest.Run)
		if err != nil {
			return RekeySnapshotResult{}, fmt.Errorf("rekey %s: mint hold key: %w", id, err)
		}
		keys.minted = &minted
		newHold = keys.minted
	}

	// A stop snapshot that cannot be read as it stands ends the pass here,
	// before its image is moved for it: there is nothing to pair the image
	// with under a new key, and the record would stay with it under the
	// old one. (An image that cannot be read is different: it is best
	// effort, and its disk snapshot and the record move on without it.)
	if manifest.Purpose != PurposeMemory {
		if whole, wErr := s.wholeForRekey(ctx, id, req.Legacy); wErr != nil {
			return RekeySnapshotResult{}, wErr
		} else if !whole {
			return RekeySnapshotResult{}, fmt.Errorf("%w: rekey %s: it cannot be read as it stands", ErrIncomplete, id)
		}
	}
	// The other half of a stop moves first (movePair): a failure there
	// then leaves this snapshot where it is.
	pair, pairID, pairRemaining, pairReason, pErr := s.movePair(ctx, req, manifest, id, tenant, newHold, ofPair, lockedPair, keys)
	if pErr != nil {
		return RekeySnapshotResult{}, pErr
	}
	if pair == pairPending {
		// The other half did not move, for a reason a retry clears. The
		// asked-for snapshot stays with it: moved alone, it would leave the
		// record under the old key naming, under the new one, one object of
		// the stop. Nothing moved, so what is under the old key is the
		// two, and the record while it is under that key too.
		recordRemaining := 0
		if kid, ok := s.recordKeyOf(ctx, manifest.Run); ok && kid == oldKID {
			recordRemaining = 1
		}
		return RekeySnapshotResult{
			Snapshot:         id,
			Run:              manifest.Run,
			Tenant:           tenant,
			Status:           RekeyPending,
			OldKID:           oldKID,
			NewKID:           newHold.KID,
			NewWrapped:       newHold.Wrapped,
			OldAttempt:       manifest.Attempt,
			OldKeysRemaining: 1 + pairRemaining + recordRemaining,
			Pair:             pairID,
			PairRemaining:    pairRemaining,
			RecordRemaining:  recordRemaining,
			pairLegacy:       s.legacySnapshot(ctx, pairID),
			Reason:           pairReason,
		}, nil
	}

	// Step 2: transcode each chunk from old attempt to new attempt, checking
	// ciphertext size and SHA-256 and hashing plaintext as it streams through.
	if err := hook(2); err != nil {
		return RekeySnapshotResult{}, err
	}
	newAttemptBytes := make([]byte, 8)
	if _, err := rand.Read(newAttemptBytes); err != nil {
		return RekeySnapshotResult{}, err
	}
	newAttempt := hex.EncodeToString(newAttemptBytes)

	oldAEAD, err := oldKeys.chunk(id)
	if err != nil {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: old chunk key: %w", id, err)
	}
	newAEAD, err := newHold.ChunkAEAD(id)
	if err != nil {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: new chunk key: %w", id, err)
	}

	dropNewAttempt := func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_, _, _, _ = s.deleteUnnamedAttempt(cleanCtx, id, newAttempt)
	}
	// failed ends a pass whose asked-for snapshot could not be read as it
	// stands: the reading of the old attempt (step 2), and its stream
	// hash (step 3). A failure of this host's own new attempt is not one.
	// A memory image asked for by itself, whose
	// disk snapshot moved first, is then left where it is and counted, and
	// its run's record moves to the disk snapshot's key: the end the same
	// pass reaches when the disk snapshot is what was asked for
	// (movePair's pair that cannot be used). Any other failure stops the
	// whole re-key.
	var oldHoldPtr *HoldKey
	if hasOldHold {
		oldHoldPtr = &oldHold
	}
	failed := func(cause error) (RekeySnapshotResult, error) {
		dropNewAttempt()
		if !ofPair && manifest.Purpose == PurposeMemory && pair == pairWhole && cantUse(cause) {
			return s.imageLeftUnusable(ctx, req, manifest, id, tenant, oldKID, oldHoldPtr, newHold, hook, pairID, cause)
		}
		return RekeySnapshotResult{}, cause
	}

	streamHash := sha256.New()
	var streamBytes int64
	newChunks := make([]Chunk, len(manifest.Chunks))
	var newStored int64
	for i, want := range manifest.Chunks {
		if !s.now().Before(lastPin.Add(pinEvery)) {
			if err := s.Pin(ctx, id); err != nil {
				return failed(fmt.Errorf("rekey %s: refresh pin: %w", id, err))
			}
			lastPin = s.now()
		}
		ct, err := s.objects.Get(ctx, s.chunkKey(id, manifest.Attempt, i), want.Size+1)
		if err != nil {
			if !errors.Is(err, s3.ErrNotFound) {
				return failed(fmt.Errorf("rekey %s: read chunk %d: %w", id, i, err))
			}
			// A chunk the manifest names is gone. Either the snapshot is not
			// whole, or another pass changed it after this one read its
			// manifest (a re-key deletes the attempt it read of). The manifest
			// is read once more, so that a sound snapshot is never reported
			// for one that cannot be used.
			now, lookErr := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
			switch {
			case errors.Is(lookErr, s3.ErrNotFound):
				return failed(fmt.Errorf("%w: %s", ErrNoSnapshot, id))
			case lookErr != nil:
				return failed(fmt.Errorf("rekey %s: read chunk %d: %w", id, i, err))
			case !bytes.Equal(now, raw):
				dropNewAttempt()
				return RekeySnapshotResult{
					Snapshot:         id,
					Run:              manifest.Run,
					Tenant:           tenant,
					Status:           RekeyConflicted,
					OldKID:           oldKID,
					NewKID:           newHold.KID,
					NewWrapped:       newHold.Wrapped,
					OldAttempt:       manifest.Attempt,
					NewAttempt:       newAttempt,
					OldKeysRemaining: 1,
					Reason:           "snapshot changed under the re-key (another pass moved or re-wrapped it); nothing was written",
				}, nil
			}
			return failed(fmt.Errorf("%w: rekey %s: read chunk %d: %w", ErrIncomplete, id, i, err))
		}
		if int64(len(ct)) != want.Size {
			return failed(fmt.Errorf("%w: rekey %s: chunk %d size %d != %d", ErrCorrupt, id, i, len(ct), want.Size))
		}
		gotSum := sha256.Sum256(ct)
		if hex.EncodeToString(gotSum[:]) != want.SHA256 {
			return failed(fmt.Errorf("%w: rekey %s: chunk %d sha256 mismatch", ErrCorrupt, id, i))
		}
		if len(ct) < nonceSize+tagSize {
			return failed(fmt.Errorf("%w: rekey %s: chunk %d truncated", ErrCorrupt, id, i))
		}
		oldAAD, err := oldKeys.aad(id, manifest.Attempt, i)
		if err != nil {
			return failed(err)
		}
		plain, err := oldAEAD.Open(nil, ct[:nonceSize], ct[nonceSize:], oldAAD)
		if err != nil {
			return failed(fmt.Errorf("%w: rekey %s: open chunk %d: %v", ErrCorrupt, id, i, err))
		}
		streamHash.Write(plain)
		streamBytes += int64(len(plain))
		newAAD, err := newHold.ChunkAAD(id, newAttempt, i)
		if err != nil {
			clear(plain)
			return failed(err)
		}
		out := make([]byte, nonceSize, nonceSize+len(plain)+tagSize)
		if _, err := rand.Read(out[:nonceSize]); err != nil {
			clear(plain)
			return failed(err)
		}
		out = newAEAD.Seal(out, out[:nonceSize], plain, newAAD)
		clear(plain)
		newDigest := sha256.Sum256(out)
		if err := s.objects.Put(ctx, s.chunkKey(id, newAttempt, i), out, s3.PutOptions{IfAbsent: true, ContentType: "application/octet-stream"}); err != nil {
			return failed(fmt.Errorf("rekey %s: write chunk %d: %w", id, i, err))
		}
		newChunks[i] = Chunk{Size: int64(len(out)), SHA256: hex.EncodeToString(newDigest[:])}
		newStored += int64(len(out))
	}

	// Step 3: verify plaintext stream hash equals old sealed streamSha256,
	// verify new attempt is whole, and re-pin immediately before the swap.
	if err := hook(3); err != nil {
		return failed(err)
	}
	if hex.EncodeToString(streamHash.Sum(nil)) != manifest.StreamSHA256 || streamBytes != manifest.StreamBytes {
		return failed(fmt.Errorf("%w: rekey %s: transcoded stream hash/size does not match old manifest", ErrCorrupt, id))
	}
	newManifest := Manifest{
		Version:            manifestVersion,
		ID:                 manifest.ID,
		Purpose:            manifest.Purpose,
		Run:                manifest.Run,
		Tenant:             tenant,
		KID:                newHold.KID,
		WrappedKey:         newHold.Wrapped,
		CreatedAt:          manifest.CreatedAt,
		Parent:             manifest.Parent,
		DiskSnapshot:       manifest.DiskSnapshot,
		GUID:               manifest.GUID,
		ParentGUID:         manifest.ParentGUID,
		Depth:              manifest.Depth,
		Attempt:            newAttempt,
		ChunkBytes:         manifest.ChunkBytes,
		Chunks:             newChunks,
		StreamBytes:        manifest.StreamBytes,
		StoredBytes:        newStored,
		StreamSHA256:       manifest.StreamSHA256,
		ParentStreamSHA256: manifest.ParentStreamSHA256,
		v2:                 true,
	}
	if err := s.checkChunks(ctx, &newManifest); err != nil {
		dropNewAttempt()
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: verify new attempt: %w", id, err)
	}
	if err := s.Pin(ctx, id); err != nil {
		dropNewAttempt()
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: pre-swap pin: %w", id, err)
	}

	// Step 4: conditional manifest swap with If-Match.
	if err := hook(4); err != nil {
		dropNewAttempt()
		return RekeySnapshotResult{}, err
	}
	freshBytes, err := holdKey{s, newHold}.seal(&newManifest)
	if err != nil {
		dropNewAttempt()
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: seal new manifest: %w", id, err)
	}
	err = s.objects.Put(ctx, s.manifestKey(id), freshBytes, s3.PutOptions{IfMatch: etag, ContentType: "application/json"})
	if errors.Is(err, s3.ErrPreconditionFailed) {
		now, readErr := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
		if readErr != nil {
			// Ambiguous outcome: a retried PUT may have landed and been
			// rejected by itself on retry, and we cannot read back to confirm.
			// Never drop newAttempt when the read-back failed; leave it for Collect.
			return RekeySnapshotResult{}, fmt.Errorf("rekey %s: verify 412 manifest read-back: %w", id, readErr)
		}
		if !bytes.Equal(now, freshBytes) {
			dropNewAttempt()
			return RekeySnapshotResult{
				Snapshot:         id,
				Run:              manifest.Run,
				Tenant:           tenant,
				Status:           RekeyConflicted,
				OldKID:           oldKID,
				NewKID:           newHold.KID,
				OldAttempt:       manifest.Attempt,
				NewAttempt:       newAttempt,
				OldKeysRemaining: 1,
				Reason:           "manifest changed before re-key swap (If-Match 412)",
			}, nil
		}
	} else if err != nil {
		// Ambiguous write outcome: leave new attempt for Collect rather than
		// deleting chunks that may already be named by a landed manifest.
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: swap manifest: %w", id, err)
	}

	// Step 5: read manifest back (must be new one) and check condemned copy;
	// verify new attempt is still whole before touching the old attempt.
	if err := hook(5); err != nil {
		return RekeySnapshotResult{}, err
	}
	afterBytes, err := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
	if err != nil {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: verify swapped manifest: %w", id, err)
	}
	if !bytes.Equal(afterBytes, freshBytes) {
		return RekeySnapshotResult{
			Snapshot:         id,
			Run:              manifest.Run,
			Tenant:           tenant,
			Status:           RekeyConflicted,
			OldKID:           oldKID,
			NewKID:           newHold.KID,
			OldAttempt:       manifest.Attempt,
			NewAttempt:       newAttempt,
			OldKeysRemaining: 1,
			Reason:           "manifest replaced immediately after swap; old attempt kept",
		}, nil
	}
	if condemnedRaw, err := s.objects.Get(ctx, s.condemnedKey(id), maxSmallObject); err == nil {
		condemned, pErr := s.parseManifest(id, condemnedRaw)
		if pErr != nil || condemned.Attempt == manifest.Attempt {
			return RekeySnapshotResult{
				Snapshot:         id,
				Run:              manifest.Run,
				Tenant:           tenant,
				Status:           RekeyPending,
				OldKID:           oldKID,
				NewKID:           newHold.KID,
				NewWrapped:       newHold.Wrapped,
				OldAttempt:       manifest.Attempt,
				NewAttempt:       newAttempt,
				OldKeysRemaining: 1,
				Reason:           "condemned copy names old attempt; collection is mid-decision",
			}, nil
		}
	} else if !errors.Is(err, s3.ErrNotFound) {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: post-swap condemned check: %w", id, err)
	}
	if err := s.checkChunks(ctx, &newManifest); err != nil {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: post-swap verify new attempt: %w", id, err)
	}

	// Step 6: delete old attempt through the collector's unnamed-attempt guard.
	if err := hook(6); err != nil {
		return RekeySnapshotResult{}, err
	}
	deleted, _, _, err := s.deleteUnnamedAttempt(ctx, id, manifest.Attempt)
	if err != nil {
		return RekeySnapshotResult{}, fmt.Errorf("rekey %s: delete old attempt: %w", id, err)
	}
	oldRemaining := 0
	reason := ""
	pending := false
	if !deleted {
		oldRemaining = 1
		pending = true
		reason = "old attempt still referenced by manifest or condemned copy"
	}

	// Step 7: the record's next generation is written under newHold (state
	// and owner unchanged) and earlier generations deleted: for a stop, only
	// once its two objects are under the new key, so that the record never
	// names under the new key an image left under the old one.
	if err := hook(7); err != nil {
		return RekeySnapshotResult{}, err
	}
	if pairRemaining > 0 {
		oldRemaining += pairRemaining
	}
	if pairRemaining > 0 && reason == "" {
		reason = pairReason
	}
	pending = pending || pair == pairPending || (pair == pairUnusable && pairRemaining > 0)
	var recordGen uint64
	var recordRemaining int
	if !ofPair && pair != pairPending && (manifest.Purpose == PurposeStop || manifest.Purpose == PurposeMemory) && manifest.Run != "" {
		var oldHoldPtr *HoldKey
		if hasOldHold {
			oldHoldPtr = &oldHold
		}
		gen, recRem, recReason, rewrote, rErr := s.rekeyRunStoppedRecord(ctx, manifest.Run, id, tenant, oldHoldPtr, newHold, req.Legacy)
		if rErr != nil {
			return RekeySnapshotResult{}, rErr
		}
		if rewrote {
			recordGen = gen
		}
		recordRemaining = recRem
		if recRem > 0 {
			oldRemaining += recRem
			if reason == "" {
				reason = recReason
			}
		}
	}

	status := RekeyDone
	if pending {
		status = RekeyPending
	}
	res := RekeySnapshotResult{
		Snapshot:         id,
		Run:              manifest.Run,
		Tenant:           tenant,
		Status:           status,
		OldKID:           oldKID,
		NewKID:           newHold.KID,
		NewWrapped:       newHold.Wrapped,
		OldAttempt:       manifest.Attempt,
		NewAttempt:       newAttempt,
		RecordGeneration: recordGen,
		OldKeysRemaining: oldRemaining,
		Reason:           reason,
		Pair:             pairID,
		PairRemaining:    pairRemaining,
		RecordRemaining:  recordRemaining,
	}
	if pair == pairUnusable {
		res.Left, res.LeftRemaining = pairID, pairRemaining
	}
	res.pairLegacy = s.legacySnapshot(ctx, pairID)
	return res, nil
}

// imageLeftUnusable ends a pass that was asked for a memory image which
// cannot be read as it stands, after its disk snapshot moved under the new
// key: the image is left where it is and counted while its manifest
// stands, and the run's record moves to the disk snapshot's key. It is the
// end the same pass reaches when the disk snapshot is what was asked for
// with an image that cannot be used (movePair).
func (s *Store) imageLeftUnusable(ctx context.Context, req RekeySnapshotRequest, manifest *Manifest, id, tenant, oldKID string, oldHold, newHold *HoldKey, hook func(int) error, pairID string, cause error) (RekeySnapshotResult, error) {
	if err := hook(7); err != nil {
		return RekeySnapshotResult{}, err
	}
	left := 1
	if _, mErr := s.manifestForRekey(ctx, id, req.Legacy); errors.Is(mErr, ErrNoSnapshot) {
		left = 0
	}
	res := RekeySnapshotResult{
		Snapshot:         id,
		Run:              manifest.Run,
		Tenant:           tenant,
		Status:           RekeyPending,
		OldKID:           oldKID,
		NewKID:           newHold.KID,
		NewWrapped:       newHold.Wrapped,
		OldAttempt:       manifest.Attempt,
		OldKeysRemaining: left,
		Reason:           fmt.Sprintf("the memory image could not be re-keyed and is left as it is: %v", cause),
		Pair:             pairID,
		Left:             id,
		LeftRemaining:    left,
	}
	gen, remaining, recordReason, rewrote, err := s.rekeyRunStoppedRecord(ctx, manifest.Run, id, tenant, oldHold, newHold, req.Legacy)
	if err != nil {
		return RekeySnapshotResult{}, err
	}
	if rewrote {
		res.RecordGeneration = gen
	}
	res.RecordRemaining = remaining
	res.OldKeysRemaining += remaining
	if remaining > 0 {
		res.Reason += "; " + recordReason
	}
	return res, nil
}

func (s *Store) legacyReadPolicy() bool {
	s.custodyMu.RLock()
	defer s.custodyMu.RUnlock()
	return s.legacyRead
}

// legacySnapshotRun returns the run ID recorded on a legacy v1 manifest when
// explicit legacy migration is requested.
func (s *Store) legacySnapshotRun(ctx context.Context, id string) (string, error) {
	raw, err := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
	if err != nil {
		return "", err
	}
	v, err := InspectEnvelopeVersion(raw)
	if err != nil || v != envelopeVersion {
		return "", fmt.Errorf("snapshot %s is not a v1 manifest", id)
	}
	doc, key, err := OpenV1IfAllowed(s.keys, kindManifest, id, raw, V1ReadPolicy{AllowLegacyRead: true})
	if err != nil {
		return "", err
	}
	var m Manifest
	if err := json.Unmarshal(doc, &m); err != nil {
		return "", err
	}
	if m.Run != "" {
		return m.Run, nil
	}
	return key.Owner, nil
}

// parentStreamSHAForMigration reads parent's StreamSHA256 during v1->v2
// snapshot migration (supporting base images, already-migrated v2 parents, and
// not-yet-migrated v1 parents). When bases is supplied and parentID is a base
// image, verifies the bucket manifest's stream hash matches the blessed table.
func (s *Store) parentStreamSHAForMigration(ctx context.Context, parentID string, bases map[string]string) (string, error) {
	raw, err := s.objects.Get(ctx, s.manifestKey(parentID), maxSmallObject)
	if err != nil {
		return "", err
	}
	version, err := InspectEnvelopeVersion(raw)
	if err != nil {
		return "", err
	}
	switch version {
	case EnvelopeVersionV2:
		opened, err := OpenPublicV2(s.keys, kindManifest, parentID, raw)
		if err != nil {
			return "", err
		}
		m := manifestOfPublic(&opened)
		hold, err := s.source().Unwrap(m.Tenant, m.Run, m.WrappedKey)
		if err != nil {
			return "", err
		}
		defer hold.Zero()
		if err := m.openSealed(hold); err != nil {
			return "", err
		}
		if !validSHA256(m.StreamSHA256) {
			return "", fmt.Errorf("%w: parent %s has no stream hash", ErrCorrupt, parentID)
		}
		return m.StreamSHA256, nil
	case envelopeVersion:
		doc, _, err := OpenV1IfAllowed(s.keys, kindManifest, parentID, raw, V1ReadPolicy{AllowLegacyRead: true})
		if err != nil {
			return "", err
		}
		var m Manifest
		if err := json.Unmarshal(doc, &m); err != nil || !validSHA256(m.StreamSHA256) {
			return "", fmt.Errorf("%w: v1 parent %s has no stream hash", ErrCorrupt, parentID)
		}
		if IsBaseID(parentID) && len(bases) > 0 {
			blessed, ok := bases[parentID]
			if !ok {
				return "", fmt.Errorf("%w: base parent %s is not in blessed bases table", ErrCorrupt, parentID)
			}
			if m.StreamSHA256 != blessed {
				return "", fmt.Errorf("%w: base parent %s stream hash %s does not match blessed %s", ErrCorrupt, parentID, m.StreamSHA256, blessed)
			}
		}
		return m.StreamSHA256, nil
	default:
		return "", fmt.Errorf("parent %s has unsupported envelope version %d", parentID, version)
	}
}

// stopsMemoryImage is the memory image the run's newest record names
// beside its disk snapshot snapshotID, when it names one. Public sections
// alone are read for a v2 record, so this costs no tenant key.
func (s *Store) stopsMemoryImage(ctx context.Context, runID, snapshotID string, legacy bool) (string, error) {
	newest, err := s.newest(ctx, runID)
	if err != nil || newest == 0 {
		return "", err
	}
	raw, err := s.objects.Get(ctx, s.recordKey(runID, newest), maxSmallObject)
	if errors.Is(err, s3.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	version, err := InspectEnvelopeVersion(raw)
	if err != nil {
		return "", err
	}
	switch version {
	case EnvelopeVersionV2:
		opened, err := OpenPublicV2(s.keys, kindRecord, recordName(runID, newest), raw)
		if err != nil {
			return "", err
		}
		pub := opened.Record()
		if pub.State == RecordDestroyed || pub.Snapshot != snapshotID || !validID(pub.MemorySnapshot) || IsBaseID(pub.MemorySnapshot) {
			return "", nil
		}
		return pub.MemorySnapshot, nil
	case envelopeVersion:
		if !legacy {
			return "", nil
		}
		doc, key, err := OpenV1IfAllowed(s.keys, kindRecord, recordName(runID, newest), raw, V1ReadPolicy{AllowLegacyRead: true})
		if err != nil {
			return "", err
		}
		clear(key.raw)
		rec, _, err := recordOfDocument(runID, newest, doc, key)
		if err != nil {
			return "", err
		}
		if rec.State == RecordDestroyed || rec.Snapshot != snapshotID || rec.MemorySnapshot == "" {
			return "", nil
		}
		return rec.MemorySnapshot, nil
	default:
		return "", fmt.Errorf("record %s has unsupported version %d", runID, version)
	}
}

// lockRekeyPair locks a and b for a re-key, in one order whatever they are
// given in, and returns what unlocks both.
func (s *Store) lockRekeyPair(a, b string) func() {
	if b == "" || b == a {
		return s.lockRekey(a)
	}
	first, second := a, b
	if second < first {
		first, second = second, first
	}
	unlockFirst := s.lockRekey(first)
	if rekeyBetweenLocks != nil {
		rekeyBetweenLocks()
	}
	unlockSecond := s.lockRekey(second)
	return func() {
		unlockSecond()
		unlockFirst()
	}
}

// rekeyBetweenLocks is a test's hold between a pair's two locks: what makes
// two passes, each asked for one half of a stop, meet between them. nil
// otherwise.
var rekeyBetweenLocks func()

// tryLockRekey is lockRekey that gives up at once when another pass of
// this daemon holds the object.
func (s *Store) tryLockRekey(id string) (func(), bool) {
	s.rekeyMu.Lock()
	if s.rekeyLocks == nil {
		s.rekeyLocks = map[string]*rekeyLockEntry{}
	}
	entry := s.rekeyLocks[id]
	if entry == nil {
		entry = &rekeyLockEntry{}
		s.rekeyLocks[id] = entry
	}
	entry.refs++
	s.rekeyMu.Unlock()
	if !entry.mu.TryLock() {
		s.rekeyMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.rekeyLocks[id] == entry {
			delete(s.rekeyLocks, id)
		}
		s.rekeyMu.Unlock()
		return nil, false
	}
	return func() {
		entry.mu.Unlock()
		s.rekeyMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.rekeyLocks[id] == entry {
			delete(s.rekeyLocks, id)
		}
		s.rekeyMu.Unlock()
	}, true
}

// manifestForRekey reads a snapshot's manifest as a re-key may: a v1 one
// only when the request allows legacy migration, whatever the store's
// own policy is for v1 reads.
func (s *Store) manifestForRekey(ctx context.Context, id string, legacy bool) (*Manifest, error) {
	raw, err := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
	if errors.Is(err, s3.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, id)
	}
	if err != nil {
		return nil, err
	}
	version, err := InspectEnvelopeVersion(raw)
	if err != nil {
		return nil, fmt.Errorf("rekey %s: %w", id, err)
	}
	switch version {
	case EnvelopeVersionV2:
		opened, err := OpenPublicV2(s.keys, kindManifest, id, raw)
		if err != nil {
			return nil, fmt.Errorf("rekey %s: %w", id, err)
		}
		return manifestOfPublic(&opened), nil
	case envelopeVersion:
		if !legacy {
			return nil, fmt.Errorf("%w: snapshot %s is v1 and legacy migration was not requested", ErrV1Refused, id)
		}
		doc, key, err := OpenV1IfAllowed(s.keys, kindManifest, id, raw, V1ReadPolicy{AllowLegacyRead: true})
		if err != nil {
			return nil, fmt.Errorf("rekey %s: %w", id, err)
		}
		clear(key.raw)
		var migrated Manifest
		if err := json.Unmarshal(doc, &migrated); err != nil || migrated.ID != id || !validAttempt(migrated.Attempt) || len(migrated.Chunks) == 0 {
			return nil, fmt.Errorf("%w: v1 manifest %s is malformed", ErrCorrupt, id)
		}
		return &migrated, nil
	default:
		return nil, fmt.Errorf("rekey %s: unsupported envelope version %d", id, version)
	}
}

// pairOf is the other object of the stop id is half of, read without the
// re-key locks, so that they can be taken for both: "" when there is
// none, and when it cannot be told yet (the pass itself says why).
func (s *Store) pairOf(ctx context.Context, id string, legacy bool) string {
	manifest, err := s.manifestForRekey(ctx, id, legacy)
	if err != nil {
		return ""
	}
	other, ok, _ := s.stopsPair(ctx, manifest, id, legacy)
	if !ok {
		return ""
	}
	return other
}

// pairState says where the other object of a stop's pair stands after
// movePair.
type pairState int

const (
	// pairNone: the snapshot is no half of a stop that has a memory image.
	pairNone pairState = iota
	// pairWhole: under the new key.
	pairWhole
	// pairUnusable: gone, or not whole. Left where it is, as a resume
	// leaves it; it counts as remaining while it exists.
	pairUnusable
	// pairPending: still under the old key, for a reason a retry clears.
	pairPending
)

// stopsPair is the other object of the stop this snapshot is half of: for
// a stop snapshot, the memory image its run's record names beside it;
// for a memory image, the disk snapshot it pairs with, when the record
// names the two together. What the record's public section names is held
// to what stands: the image must be a memory image that pairs with this
// disk snapshot, and never the snapshot itself.
func (s *Store) stopsPair(ctx context.Context, manifest *Manifest, id string, legacy bool) (string, bool, error) {
	if manifest.Purpose == PurposeMemory {
		disk := manifest.DiskSnapshot
		if !validID(disk) || IsBaseID(disk) || disk == id {
			return "", false, nil
		}
		named, err := s.stopsMemoryImage(ctx, manifest.Run, disk, legacy)
		return disk, named == id, err
	}
	named, err := s.stopsMemoryImage(ctx, manifest.Run, id, legacy)
	if err != nil || named == "" {
		return "", false, err
	}
	image, err := s.manifestForRekey(ctx, named, legacy)
	if errors.Is(err, ErrNoSnapshot) {
		// Named and gone: nothing is under the old key to move.
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if image.Purpose != PurposeMemory || image.DiskSnapshot != id {
		return "", false, nil
	}
	return named, true, nil
}

// cantUse says whether a re-key failed because the snapshot itself cannot
// be used: gone, or not whole, or failing verification. A snapshot another
// pass changed as it was read is not one: that answers RekeyConflicted.
func cantUse(err error) bool {
	return errors.Is(err, ErrNoSnapshot) || errors.Is(err, ErrIncomplete) || errors.Is(err, ErrCorrupt)
}

// movePair re-keys, under newHold, the other object of the stop this
// snapshot is half of, before this snapshot moves: a failure there then
// leaves this snapshot where it is. The stop's record is not touched
// here; it moves last, and only once both objects are under the new key
// (step 7). locked is the other object the pass took its locks with, when
// it could tell of it before: one found since is locked now, or left to
// the pass that holds it.
//
// A memory image is best effort everywhere else, where one that is not
// whole sends a resume to the disk, and is here too: one that cannot be
// re-keyed for that reason is left under the old key and counted, and
// the disk snapshot and the record move. Any other failure stops the
// whole re-key.
func (s *Store) movePair(ctx context.Context, req RekeySnapshotRequest, manifest *Manifest, id, tenant string, newHold *HoldKey, ofPair bool, locked string, keys *rekeyKeys) (pair pairState, other string, remaining int, reason string, err error) {
	if ofPair || manifest.Run == "" || (manifest.Purpose != PurposeStop && manifest.Purpose != PurposeMemory) {
		return pairNone, "", 0, "", nil
	}
	other, ok, err := s.stopsPair(ctx, manifest, id, req.Legacy)
	if err != nil || !ok {
		return pairNone, "", 0, "", err
	}
	kind := "memory image"
	if manifest.Purpose == PurposeMemory {
		kind = "disk snapshot"
	}
	if other != locked {
		unlock, ok := s.tryLockRekey(other)
		if !ok {
			return pairPending, other, 1, "the stop's " + kind + " " + other + " is being re-keyed by another pass", nil
		}
		defer unlock()
	}
	pairReq := req
	pairReq.ID, pairReq.NewHold = other, newHold
	res, err := s.rekeySnapshot(ctx, pairReq, true, keys)
	if err == nil && res.Status == RekeyConflicted {
		// Another pass changed it as this one read it: whether it now
		// stands under this key or under another, one more pass says.
		res, err = s.rekeySnapshot(ctx, pairReq, true, keys)
	}
	switch {
	case err == nil && (res.Status == RekeyDone || res.Status == RekeyAlready):
		// Under the new key. What its pass leaves under the old key is an
		// attempt no manifest names any more, awaiting collection: said
		// (remaining), and no reason to hold the record back.
		return pairWhole, other, res.OldKeysRemaining, res.Reason, nil
	case err == nil:
		return pairPending, other, max(res.OldKeysRemaining, 1), "the stop's " + kind + " " + other + " is still under the old key: " + res.Reason, nil
	case cantUse(err) && (manifest.Purpose != PurposeMemory || errors.Is(err, ErrNoSnapshot)):
		// A memory image that cannot be used is no reason to stop (it is
		// best effort everywhere else), and neither is a pair that is
		// gone. A disk snapshot that cannot be used is: asked for the
		// image, the record would then name a disk snapshot left under
		// the old key. It counts as remaining while its manifest stands:
		// a chunk that is gone and a manifest that is gone fail alike.
		left := 1
		if _, mErr := s.manifestForRekey(ctx, other, req.Legacy); errors.Is(mErr, ErrNoSnapshot) {
			left = 0
		}
		return pairUnusable, other, left, fmt.Sprintf("the stop's %s %s could not be re-keyed and is left as it is: %v", kind, other, err), nil
	default:
		return pairNone, other, 0, "", fmt.Errorf("rekey %s: the stop's %s %s: %w", id, kind, other, err)
	}
}

// rekeyRunStoppedRecord implements step 7 of §5: if runID's newest record is
// RecordStopped naming snapshotID and still under an old key (or v1), writes
// generation+1 under newHold (preserving state and owner) and deletes earlier
// generations.
func (s *Store) rekeyRunStoppedRecord(ctx context.Context, runID, snapshotID, tenant string, oldHold *HoldKey, newHold *HoldKey, legacy bool) (gen uint64, remaining int, reason string, rewrote bool, err error) {
	newest, err := s.newest(ctx, runID)
	if err != nil {
		return 0, 0, "", false, fmt.Errorf("rekey record %s: %w", runID, err)
	}
	if newest == 0 {
		return 0, 0, "", false, nil
	}
	raw, err := s.objects.Get(ctx, s.recordKey(runID, newest), maxSmallObject)
	if errors.Is(err, s3.ErrNotFound) {
		return 0, 0, "", false, nil
	}
	if err != nil {
		return 0, 0, "", false, fmt.Errorf("rekey record %s: %w", runID, err)
	}
	version, err := InspectEnvelopeVersion(raw)
	if err != nil {
		return 0, 0, "", false, err
	}
	var rec *Record
	switch version {
	case EnvelopeVersionV2:
		opened, err := OpenPublicV2(s.keys, kindRecord, recordName(runID, newest), raw)
		if err != nil {
			return 0, 0, "", false, err
		}
		pub := opened.Record()
		rec = &Record{
			Version: pub.Version, Tenant: pub.Tenant, Run: pub.Run, KID: pub.KID,
			Generation: pub.Generation, State: pub.State, Owner: pub.Owner, WrittenAt: pub.WrittenAt,
			Snapshot: pub.Snapshot, MemorySnapshot: pub.MemorySnapshot, Write: pub.Write, WrappedKey: opened.WrappedKey, opened: &opened, fmk: opened.FMKID, v2: true,
		}
		if rec.State == RecordDestroyed {
			return 0, 0, "", false, nil
		}
		if rec.Snapshot != snapshotID && rec.MemorySnapshot != snapshotID {
			// Record no longer points at this snapshot (e.g. an older ancestor).
			return 0, 0, "", false, nil
		}
		if rec.State == RecordRunning || rec.State == RecordForked {
			if rec.KID != newHold.KID {
				return 0, 1, fmt.Sprintf("run %s is %s under old key %s; push new key to holder", runID, rec.State, rec.KID), false, nil
			}
			return 0, 0, "", false, nil
		}
		if rec.KID == newHold.KID {
			// Already on newHold: clean up any leftover earlier generations.
			_ = s.DeleteOlderRecords(ctx, runID, newest)
			return newest, 0, "", false, nil
		}
		// Open sealed section under the record's hold key (may be oldHold or
		// another key if the record's kid differed from the snapshot's).
		var recHold HoldKey
		var closeRecHold bool
		if oldHold != nil && oldHold.KID == rec.KID {
			recHold = *oldHold
		} else {
			recHold, err = s.source().Unwrap(rec.Tenant, rec.Run, rec.WrappedKey)
			if err != nil {
				return 0, 0, "", false, err
			}
			closeRecHold = true
		}
		plain, err := OpenSealedV2(kindRecord, recordName(runID, newest), *rec.opened, recHold)
		if closeRecHold {
			recHold.Zero()
		}
		if err != nil {
			return 0, 0, "", false, err
		}
		sec, err := DecodeRecordSealedV2(plain)
		if err != nil {
			return 0, 0, "", false, err
		}
		rec.Payload = sec.Payload

	case envelopeVersion:
		if !legacy {
			return 0, 1, fmt.Sprintf("run %s record is v1 and legacy migration was not requested", runID), false, nil
		}
		doc, key, err := OpenV1IfAllowed(s.keys, kindRecord, recordName(runID, newest), raw, V1ReadPolicy{AllowLegacyRead: true})
		if err != nil {
			return 0, 0, "", false, err
		}
		clear(key.raw)
		rec, _, err = recordOfDocument(runID, newest, doc, key)
		if err != nil {
			return 0, 0, "", false, err
		}
		if rec.State == RecordDestroyed {
			return 0, 0, "", false, nil
		}
		if rec.Snapshot != snapshotID && rec.MemorySnapshot != snapshotID {
			return 0, 0, "", false, nil
		}
		if rec.State != RecordStopped {
			return 0, 1, fmt.Sprintf("run %s is %s under v1", runID, rec.State), false, nil
		}
	default:
		return 0, 0, "", false, fmt.Errorf("record %s has unsupported version %d", runID, version)
	}

	next := *rec
	next.Generation = newest + 1
	next.Tenant = tenant
	next.KID = newHold.KID
	if err := s.stampRecord(&next, rec.Owner); err != nil {
		return 0, 0, "", false, err
	}
	public := RecordPublicV2{
		Version: EnvelopeVersionV2, Tenant: tenant, Run: next.Run, KID: newHold.KID,
		Generation: next.Generation, State: next.State, Owner: next.Owner,
		WrittenAt: next.WrittenAt, Snapshot: next.Snapshot, MemorySnapshot: next.MemorySnapshot, Write: next.Write,
	}
	publicBytes, err := json.Marshal(public)
	if err != nil {
		return 0, 0, "", false, err
	}
	sealedBytes, err := json.Marshal(RecordSealedV2{Payload: next.Payload})
	if err != nil {
		return 0, 0, "", false, err
	}
	sealed, err := SealV2(s.keys, kindRecord, recordName(next.Run, next.Generation), publicBytes, newHold, sealedBytes)
	if err != nil {
		return 0, 0, "", false, err
	}
	if err := s.settleRotated(ctx, &next, sealed); err != nil {
		if errors.Is(err, ErrConflict) {
			return 0, 1, fmt.Sprintf("run %s record moved while re-keying", runID), false, nil
		}
		return 0, 0, "", false, err
	}
	if err := s.DeleteOlderRecords(ctx, runID, next.Generation); err != nil {
		return next.Generation, 1, fmt.Sprintf("earlier records of run %s could not be deleted: %v", runID, err), true, nil
	}
	return next.Generation, 0, "", true, nil
}

// rekeyTarget is one object a bulk re-key pass is to move.
type rekeyTarget struct {
	id     string
	run    string
	tenant string
	depth  int
	v1     bool
}

// laggingRecords lists every run whose newest record is still under one of
// kids: its snapshots may be under a newer key, so nothing selected them,
// and nothing else would move the record. Public sections alone are read.
func (s *Store) laggingRecords(ctx context.Context, kids map[string]bool) ([]RecordPublicV2, error) {
	runs, err := s.Runs(ctx)
	if err != nil {
		return nil, err
	}
	var lagging []RecordPublicV2
	for _, runID := range slices.Sorted(maps.Keys(runs)) {
		raw, err := s.objects.Get(ctx, s.recordKey(runID, runs[runID]), maxSmallObject)
		if err != nil {
			continue
		}
		if version, err := InspectEnvelopeVersion(raw); err != nil || version != EnvelopeVersionV2 {
			continue
		}
		opened, err := OpenPublicV2(s.keys, kindRecord, recordName(runID, runs[runID]), raw)
		if err != nil {
			continue
		}
		pub := opened.Record()
		// A record that names no snapshot, or a base image, is one too: a run
		// started and never stopped, written running under an old key.
		if pub.State == RecordDestroyed || !kids[pub.KID] {
			continue
		}
		lagging = append(lagging, *pub)
	}
	return lagging, nil
}

// wholeForRekey says whether a snapshot stands whole as a re-key would
// read it: its manifest there, and every chunk it names with its size.
// Gone or not whole is false without an error; what cannot be read at all
// is an error.
func (s *Store) wholeForRekey(ctx context.Context, id string, legacy bool) (bool, error) {
	manifest, err := s.manifestForRekey(ctx, id, legacy)
	if errors.Is(err, ErrNoSnapshot) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := s.checkChunks(ctx, manifest); err != nil {
		if cantUse(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// legacySnapshot says whether a snapshot's manifest is v1. (No snapshot,
// or none to be read, is not.)
func (s *Store) legacySnapshot(ctx context.Context, id string) bool {
	if id == "" {
		return false
	}
	raw, err := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
	if err != nil {
		return false
	}
	version, err := InspectEnvelopeVersion(raw)
	return err == nil && version == envelopeVersion
}

// recordKeyOf is the key ID the run's newest record stands under, as a
// re-key names it: LegacyKID for a v1 record. ok is false when the run has
// no record here, or its newest is destroyed.
func (s *Store) recordKeyOf(ctx context.Context, runID string) (string, bool) {
	newest, err := s.newest(ctx, runID)
	if err != nil || newest == 0 {
		return "", false
	}
	raw, err := s.objects.Get(ctx, s.recordKey(runID, newest), maxSmallObject)
	if err != nil {
		return "", false
	}
	version, err := InspectEnvelopeVersion(raw)
	if err != nil {
		return "", false
	}
	if version == envelopeVersion {
		return LegacyKID, true
	}
	opened, err := OpenPublicV2(s.keys, kindRecord, recordName(runID, newest), raw)
	if err != nil || opened.Record().State == RecordDestroyed {
		return "", false
	}
	return opened.Record().KID, true
}

// v1Record says whether the run's newest record is a v1 one.
func (s *Store) v1Record(ctx context.Context, runID string) (bool, bool) {
	kid, ok := s.recordKeyOf(ctx, runID)
	return ok && kid == LegacyKID, ok
}

// unusableImageDiskKey is the key the disk snapshot of a memory image
// that cannot be used stands under, when that is another key than the
// image's own and this host holds it. A bulk pass asked for such an image
// is given it: the disk snapshot then answers "already", and is not
// transcoded for an image that is left where it is whatever key is chosen.
// By this rule no object is ever moved under a key. (An earlier rule took
// "a key this pass is not retiring" for a newer one; it could not tell a
// newer key from an older one, and moved snapshots back under retired
// keys.)
func (s *Store) unusableImageDiskKey(ctx context.Context, t rekeyTarget) (HoldKey, bool) {
	image, err := s.manifestForRekey(ctx, t.id, t.v1)
	if err != nil || image.Purpose != PurposeMemory {
		return HoldKey{}, false
	}
	if whole, err := s.wholeForRekey(ctx, t.id, t.v1); err != nil || whole {
		return HoldKey{}, false
	}
	disk := image.DiskSnapshot
	if !validID(disk) || IsBaseID(disk) || disk == t.id {
		return HoldKey{}, false
	}
	imageKey := image.KID
	if imageKey == "" {
		imageKey = LegacyKID
	}
	paired, err := s.manifestForRekey(ctx, disk, false)
	if err != nil || paired.KID == "" || paired.KID == LegacyKID || paired.KID == imageKey {
		return HoldKey{}, false
	}
	hold, err := s.source().Unwrap(paired.Tenant, paired.Run, paired.WrappedKey)
	if err != nil {
		return HoldKey{}, false
	}
	return hold, true
}

// laggingKey says under which key a lagging record's disk snapshot stands.
type laggingKey int

const (
	// laggingNotTheRecords: the snapshot is not this record's run's and
	// tenant's. A forged record names it; nothing is passed over it.
	laggingNotTheRecords laggingKey = iota
	// laggingUnderOldKey: still under the record's own key, or v1, or not
	// to be read: it is a target like any other, and the pass mints or is
	// given a key as it does for any other object.
	laggingUnderOldKey
	// laggingKeyNotHeld: under another key, which this host does not hold.
	laggingKeyNotHeld
	// laggingShared: under another key this host holds.
	laggingShared
)

// laggingKeyOf says under which key a lagging record's disk snapshot
// stands, and gives that key when this host holds it. For a shared key
// the record's pass goes through that snapshot's re-key with the key
// given: the snapshot answers "already", the memory image moves first from
// wherever it stands or is left if it cannot be used, and the record moves
// last. Nothing that is under the key already is transcoded again.
//
// A key the pass was given for the snapshot's key is taken before the key
// source is asked.
func (s *Store) laggingKeyOf(ctx context.Context, pub RecordPublicV2, given []HoldKey) (laggingKey, HoldKey, *KeyNeed) {
	snapshot, err := s.manifestForRekey(ctx, pub.Snapshot, false)
	if err != nil {
		return laggingUnderOldKey, HoldKey{}, nil
	}
	if snapshot.Run != pub.Run || snapshot.Tenant != pub.Tenant {
		return laggingNotTheRecords, HoldKey{}, nil
	}
	if snapshot.KID == pub.KID {
		return laggingUnderOldKey, HoldKey{}, nil
	}
	for _, key := range given {
		if key.KID == snapshot.KID && key.Tenant == snapshot.Tenant && key.Run == snapshot.Run {
			return laggingShared, key, nil
		}
	}
	hold, err := s.source().Unwrap(snapshot.Tenant, snapshot.Run, snapshot.WrappedKey)
	if err != nil {
		var nk *NeedKeyError
		if errors.As(err, &nk) && len(nk.Missing) == 1 {
			return laggingKeyNotHeld, HoldKey{}, &nk.Missing[0]
		}
		return laggingUnderOldKey, HoldKey{}, nil
	}
	return laggingShared, hold, nil
}

// RekeyBulk re-keys a set of snapshots (all legacy v1 snapshots, snapshots
// under specific kids, a tenant's snapshots, or an explicit list) ordered
// shallowest-depth first so parents are migrated before children.
func (s *Store) RekeyBulk(ctx context.Context, opts RekeyBulkOptions) (RekeyBulkStats, error) {
	if err := s.requireRekeySupport(); err != nil {
		return RekeyBulkStats{}, err
	}
	stats := RekeyBulkStats{Reasons: []string{}, Results: []RekeySnapshotResult{}}
	kidSet := make(map[string]bool, len(opts.KIDs))
	for _, k := range opts.KIDs {
		kidSet[k] = true
	}
	explicitSet := make(map[string]bool, len(opts.Snapshots))
	for _, id := range opts.Snapshots {
		explicitSet[id] = true
	}

	var targets []rekeyTarget
	prefix := s.prefix + "snap/"
	var ids []string
	err := s.objects.Walk(ctx, prefix, func(object s3.Object) error {
		rest, ok := strings.CutPrefix(object.Key, prefix)
		if !ok {
			return nil
		}
		if id, name, ok := strings.Cut(rest, "/"); ok && name == "manifest" && validID(id) && !IsBaseID(id) {
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		return stats, err
	}
	sort.Strings(ids)
	for _, id := range ids {
		if len(explicitSet) > 0 && !explicitSet[id] {
			continue
		}
		raw, err := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
		if errors.Is(err, s3.ErrNotFound) {
			continue
		}
		if err != nil {
			return stats, err
		}
		version, err := InspectEnvelopeVersion(raw)
		if err != nil {
			stats.OldKeysRemaining++
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("%s: %v", id, err))
			continue
		}
		switch version {
		case envelopeVersion:
			if !opts.Legacy {
				// Never migrate a v1 snapshot without explicit Legacy: true (B3).
				if len(explicitSet) > 0 {
					stats.LegacyRemaining++
					stats.OldKeysRemaining++
					stats.Reasons = append(stats.Reasons, fmt.Sprintf("%s: snapshot is v1 and legacy migration was not requested", id))
				}
				continue
			}
			doc, key, err := OpenV1IfAllowed(s.keys, kindManifest, id, raw, V1ReadPolicy{AllowLegacyRead: true})
			if err != nil {
				stats.LegacyRemaining++
				stats.OldKeysRemaining++
				stats.Reasons = append(stats.Reasons, fmt.Sprintf("%s: %v", id, err))
				continue
			}
			clear(key.raw)
			var m Manifest
			if err := json.Unmarshal(doc, &m); err != nil {
				stats.LegacyRemaining++
				stats.OldKeysRemaining++
				stats.Reasons = append(stats.Reasons, fmt.Sprintf("%s: v1 manifest malformed: %v", id, err))
				continue
			}
			if m.Purpose == PurposeBase {
				continue
			}
			runID := m.Run
			if runID == "" {
				runID = key.Owner
			}
			tenant := opts.Tenants[runID]
			if tenant == "" {
				tenant = opts.Tenant
			}
			if tenant == "" {
				tenant = DefaultTenant
			}
			targets = append(targets, rekeyTarget{id: id, run: runID, tenant: tenant, depth: m.Depth, v1: true})
		case EnvelopeVersionV2:
			if opts.Legacy && len(kidSet) == 0 && opts.Tenant == "" && len(explicitSet) == 0 {
				continue
			}
			opened, err := OpenPublicV2(s.keys, kindManifest, id, raw)
			if err != nil {
				stats.OldKeysRemaining++
				stats.Reasons = append(stats.Reasons, fmt.Sprintf("%s: %v", id, err))
				continue
			}
			m := manifestOfPublic(&opened)
			if len(kidSet) > 0 && !kidSet[m.KID] {
				continue
			}
			if opts.Tenant != "" && m.Tenant != opts.Tenant {
				continue
			}
			targets = append(targets, rekeyTarget{id: id, run: m.Run, tenant: m.Tenant, depth: m.Depth})
		}
	}
	// Shallowest depth first so parents are migrated before children.
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].depth != targets[j].depth {
			return targets[i].depth < targets[j].depth
		}
		return targets[i].id < targets[j].id
	})

	var allNeeds []KeyNeed
	needSeen := map[string]bool{}
	nonKeyFailures := 0
	// Where no key was given (local key custody mints its own), one key
	// is minted per run, not per object: a stop's disk snapshot and its
	// memory image, and the record naming both, end under one key. Minted
	// per object, the record followed whichever was visited last, and a
	// resume, expecting the record's key, refused the image.
	minted := map[string]HoldKey{}
	defer func() {
		for _, key := range minted {
			key.Zero()
		}
	}()
	// What this bulk pass has counted already. An object left under an old
	// key is one object, whichever pass says so: a snapshot, counted under
	// its ID, or a run's record, counted under its run. recordAnswered is
	// a run whose record a pass answered for, moved or counted. passed is
	// every object this bulk pass has passed over.
	counted := map[string]bool{}
	unusableCounted := map[string]bool{}
	recordAnswered := map[string]bool{}
	passed := map[string]bool{}
	// count notes n more objects under an old key, as key, once in this
	// bulk pass; unusable says they are an object that cannot be used, and
	// legacy that they are v1.
	count := func(key string, n int, unusable, legacy bool) int {
		if n <= 0 || counted[key] {
			return 0
		}
		counted[key] = true
		if unusable && !unusableCounted[key] {
			unusableCounted[key] = true
			stats.Unusable++
		}
		if legacy {
			stats.LegacyRemaining++
		}
		return n
	}
	// addNeed notes a hold key this host lacks, once.
	addNeed := func(n KeyNeed) {
		k := n.Tenant + "/" + n.Run + "/" + n.KID
		if !needSeen[k] {
			needSeen[k] = true
			allNeeds = append(allNeeds, n)
		}
	}
	// passWith is one pass over t under newHold: given by the caller, minted
	// by pass, or the key its objects already share. nil where this host
	// mints none.
	passWith := func(t rekeyTarget, newHoldPtr *HoldKey) {
		res, err := s.RekeySnapshot(ctx, RekeySnapshotRequest{
			ID:      t.id,
			NewHold: newHoldPtr,
			Tenant:  t.tenant,
			Legacy:  opts.Legacy,
			Bases:   opts.Bases,
			Grace:   opts.Grace,
		})
		if err != nil {
			gone := errors.Is(err, ErrNoSnapshot)
			var nk *NeedKeyError
			switch {
			case errors.As(err, &nk):
				for _, n := range nk.Missing {
					addNeed(n)
				}
			case !gone:
				nonKeyFailures++
			}
			// Gone is nothing under an old key: no manifest stands to name
			// its chunks. Anything else that cannot be used is left where
			// it is, and counts.
			if gone {
				return
			}
			if left := count(t.id, 1, cantUse(err), t.v1); left > 0 {
				stats.OldKeysRemaining += left
				stats.Reasons = append(stats.Reasons, fmt.Sprintf("%s: %v", t.id, err))
			}
			return
		}
		stats.Results = append(stats.Results, res)
		switch res.Status {
		case RekeyDone:
			stats.Rekeyed++
		case RekeyAlready:
			stats.Already++
		case RekeyPending:
			stats.Pending++
		case RekeyConflicted:
			stats.Conflicted++
		}
		if res.RecordGeneration > 0 {
			stats.RecordsRewritten++
		}
		if res.RecordGeneration > 0 || res.RecordRemaining > 0 {
			recordAnswered[t.run] = true
		}
		// What this pass's answer leaves under an old key: the snapshot
		// itself, the other half of its stop, and the run's record, each
		// once in this bulk pass.
		left := count(t.id, res.OldKeysRemaining-res.PairRemaining-res.RecordRemaining, res.Left == t.id, t.v1)
		left += count(res.Pair, res.PairRemaining, res.Pair != "" && res.Left == res.Pair, res.pairLegacy)
		recordLegacy := false
		if res.RecordRemaining > 0 {
			_, recordLegacy = s.v1Record(ctx, t.run)
		}
		left += count("record of "+t.run, res.RecordRemaining, false, recordLegacy)
		if left > 0 {
			stats.OldKeysRemaining += left
			if res.Reason != "" {
				stats.Reasons = append(stats.Reasons, fmt.Sprintf("%s: %s", t.id, res.Reason))
			}
		}
	}
	pass := func(t rekeyTarget) {
		if passed[t.id] {
			return
		}
		passed[t.id] = true
		var newHoldPtr *HoldKey
		if hk, ok := opts.NewKeys[t.id]; ok {
			newHoldPtr = &hk
		} else if hk, ok := opts.NewKeys[t.run]; ok {
			newHoldPtr = &hk
		} else if hk, ok := minted[t.run]; ok {
			newHoldPtr = &hk
		} else if hk, ok := s.unusableImageDiskKey(ctx, t); ok {
			// An image that cannot be used: its disk snapshot is left
			// where it stands, under its own key, and is not transcoded.
			passWith(t, &hk)
			hk.Zero()
			return
		} else if hk, err := s.source().Mint(t.tenant, t.run); err == nil {
			minted[t.run] = hk
			newHoldPtr = &hk
		} else if !errors.Is(err, errNotMintedHere) {
			nonKeyFailures++
			if left := count(t.id, 1, false, t.v1); left > 0 {
				stats.OldKeysRemaining += left
			}
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("%s: mint a hold key for run %s: %v", t.id, t.run, err))
			return
		}
		passWith(t, newHoldPtr)
	}
	for _, t := range targets {
		pass(t)
	}

	// Records still under an old key once the passes above are done: left
	// by a pass cut short between its stop's move and its record's, or by a
	// run running on another host, whose record only that host can move.
	// Each is counted once.
	if len(kidSet) > 0 && len(explicitSet) == 0 {
		lagging, err := s.laggingRecords(ctx, kidSet)
		if err != nil {
			return stats, err
		}
		countRecord := func(pub RecordPublicV2, why string) {
			stats.OldKeysRemaining += count("record of "+pub.Run, 1, false, false)
			reason := fmt.Sprintf("record of %s: still under old key %s", pub.Run, pub.KID)
			if why != "" {
				reason += "; " + why
			}
			stats.Reasons = append(stats.Reasons, reason)
		}
		for _, pub := range lagging {
			if opts.Tenant != "" && pub.Tenant != opts.Tenant {
				continue
			}
			if recordAnswered[pub.Run] {
				continue
			}
			t := rekeyTarget{id: pub.Snapshot, run: pub.Run, tenant: pub.Tenant}
			if pub.State == RecordRunning || pub.State == RecordForked {
				countRecord(pub, fmt.Sprintf("run %s is %s; push new key to holder", pub.Run, pub.State))
				continue
			}
			if !validID(pub.Snapshot) || IsBaseID(pub.Snapshot) {
				// Nothing of the run's is named that a pass could move its
				// key by.
				countRecord(pub, "it names no snapshot to move its key by")
				continue
			}
			// Keys the pass was given: by the disk snapshot's ID, by the
			// memory image's, or by the run.
			var given []HoldKey
			for _, key := range []HoldKey{opts.NewKeys[t.id], opts.NewKeys[pub.MemorySnapshot], opts.NewKeys[t.run]} {
				if key.KID != "" {
					given = append(given, key)
				}
			}
			where, hold, need := s.laggingKeyOf(ctx, pub, given)
			switch where {
			case laggingNotTheRecords:
				// Nothing of another run's is passed over for it.
				countRecord(pub, "its snapshot "+pub.Snapshot+" is not its run's")
			case laggingShared:
				// Its objects are under a key this host holds already.
				passWith(t, &hold)
				hold.Zero()
			case laggingKeyNotHeld:
				// Only that key moves the record, and this host does not hold it.
				addNeed(*need)
				countRecord(pub, "it needs the hold key "+need.KID+", which this host does not hold")
			default:
				pass(t)
				if !recordAnswered[pub.Run] {
					countRecord(pub, "")
				}
			}
		}
	}

	// Count and converge any remaining legacy v1 records (destroyed records, or
	// stopped records whose manifest already swapped to v2 before a step-7 crash).
	if opts.Legacy {
		newest, err := s.Runs(ctx)
		if err != nil {
			return stats, err
		}
		for id, gen := range newest {
			raw, err := s.objects.Get(ctx, s.recordKey(id, gen), maxSmallObject)
			if err != nil {
				continue
			}
			v, err := InspectEnvelopeVersion(raw)
			if err != nil || v != envelopeVersion {
				continue
			}
			doc, key, err := OpenV1IfAllowed(s.keys, kindRecord, recordName(id, gen), raw, V1ReadPolicy{AllowLegacyRead: true})
			if err == nil {
				clear(key.raw)
				if rec, _, rErr := recordOfDocument(id, gen, doc, key); rErr == nil {
					switch rec.State {
					case RecordDestroyed:
						// A v1 destroyed record moves to a v2 destroyed record under FMK alone.
						tenant := opts.Tenants[id]
						if tenant == "" {
							tenant = opts.Tenant
						}
						if tenant == "" {
							tenant = DefaultTenant
						}
						next := *rec
						next.Generation = gen + 1
						next.Tenant = tenant
						if s.stampRecord(&next, rec.Owner) == nil {
							pub := RecordPublicV2{
								Version: EnvelopeVersionV2, Tenant: tenant, Run: next.Run,
								Generation: next.Generation, State: RecordDestroyed, Owner: next.Owner,
								WrittenAt: next.WrittenAt, Write: next.Write,
							}
							if pubBytes, mErr := json.Marshal(pub); mErr == nil {
								if sealed, sErr := SealV2(s.keys, kindRecord, recordName(next.Run, next.Generation), pubBytes, nil, nil); sErr == nil {
									if s.settleRotated(ctx, &next, sealed) == nil {
										_ = s.DeleteOlderRecords(ctx, id, next.Generation)
										stats.RecordsRewritten++
										continue
									}
								}
							}
						}
					case RecordStopped:
						// Crash recovery for legacy step 7: if the stopped snapshot
						// is already v2, rewrite this v1 stopped record under that
						// snapshot's v2 hold key so retry converges cleanly.
						if rec.Snapshot != "" {
							if snapRaw, sErr := s.objects.Get(ctx, s.manifestKey(rec.Snapshot), maxSmallObject); sErr == nil {
								if sv, vErr := InspectEnvelopeVersion(snapRaw); vErr == nil && sv == EnvelopeVersionV2 {
									if opened, oErr := OpenPublicV2(s.keys, kindManifest, rec.Snapshot, snapRaw); oErr == nil {
										mp := opened.Manifest()
										var holdPtr *HoldKey
										var unwrapped HoldKey
										hasUnwrapped := false
										if hk, ok := opts.NewKeys[id]; ok && hk.KID == mp.KID && hk.Tenant == mp.Tenant && hk.Run == mp.Run {
											holdPtr = &hk
										} else if u, uErr := s.source().Unwrap(mp.Tenant, mp.Run, opened.WrappedKey); uErr == nil {
											unwrapped = u
											hasUnwrapped = true
											holdPtr = &unwrapped
										}
										if holdPtr != nil {
											_, rem, _, rewrote, rrErr := s.rekeyRunStoppedRecord(ctx, id, rec.Snapshot, mp.Tenant, nil, holdPtr, true)
											if hasUnwrapped {
												unwrapped.Zero()
											}
											if rrErr == nil && rem == 0 && rewrote {
												stats.RecordsRewritten++
												continue
											}
										}
									}
								}
							}
						}
					}
				}
			}
			// A pass of this bulk pass may have counted it already.
			stats.OldKeysRemaining += count("record of "+id, 1, false, true)
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("run %s record generation %d is still v1", id, gen))
		}
	}
	if len(allNeeds) > 0 && stats.Rekeyed == 0 && stats.RecordsRewritten == 0 && nonKeyFailures == 0 && stats.Already == 0 {
		return stats, &NeedKeyError{Missing: allNeeds}
	}
	return stats, nil
}

// Rewrap re-wraps hold key blobs in v2 manifests and stopped records under a
// new tenant key version (rotate in "rewrap" mode; also invoked during local
// mode key-file rotation). Chunks do not move. Requires If-None-Match + If-Match.
func (s *Store) Rewrap(ctx context.Context, opts RewrapOptions) (RewrapStats, error) {
	if err := s.requireRekeySupport(); err != nil {
		return RewrapStats{}, err
	}
	s.collectMu.Lock()
	defer s.collectMu.Unlock()

	stats := RewrapStats{Reasons: []string{}}
	retireSet := make(map[int]bool, len(opts.RetireTKVersions))
	for _, v := range opts.RetireTKVersions {
		retireSet[v] = true
	}
	localSrc, isLocal := s.source().(*LocalKeySource)

	resolveWrapped := func(tenant, runID, oldWrapped string) (fresh string, needsRewrite bool, stillOld bool, err error) {
		oldParsed, err := ParseWrappedHoldKey(oldWrapped)
		if err != nil {
			return "", false, false, err
		}
		if isLocal {
			if localSrc.Current(oldWrapped) {
				return oldWrapped, false, false, nil
			}
			fresh, err = localSrc.Rewrap(tenant, runID, oldWrapped)
			if err != nil {
				return "", false, true, err
			}
			return fresh, fresh != oldWrapped, false, nil
		}
		// Pushed mode: look up Cloud-provided replacement blob by oldWrapped or KID.
		candidate := opts.Rewrapped[oldWrapped]
		if candidate == "" {
			candidate = opts.Rewrapped[oldParsed.KID]
		}
		if candidate == "" {
			if retireSet[oldParsed.TKVersion] {
				return "", false, true, nil
			}
			return oldWrapped, false, false, nil
		}
		newParsed, err := ParseWrappedHoldKey(candidate)
		if err != nil {
			return "", false, true, fmt.Errorf("%w: replacement wrapped blob: %v", ErrCorrupt, err)
		}
		if newParsed.Tenant != tenant || newParsed.KID != oldParsed.KID {
			return "", false, true, fmt.Errorf("%w: replacement wrapped blob for kid %s does not match tenant/kid", ErrCorrupt, oldParsed.KID)
		}
		if retireSet[newParsed.TKVersion] {
			return "", false, true, fmt.Errorf("%w: replacement wrapped blob for kid %s uses retired TK version %d", ErrCorrupt, oldParsed.KID, newParsed.TKVersion)
		}
		// If this host holds the key in memory, cross-check that it belongs to
		// the exact tenant and run of the object being rewritten (S13).
		if ps, ok := s.source().(*PushedKeySource); ok {
			if held, uErr := ps.Unwrap(tenant, runID, oldWrapped); uErr == nil {
				held.Zero()
			} else if !errors.Is(uErr, ErrNeedKey) {
				return "", false, true, fmt.Errorf("%w: held key for kid %s does not match tenant %s run %s: %v", ErrCorrupt, oldParsed.KID, tenant, runID, uErr)
			}
		}
		if candidate == oldWrapped {
			return oldWrapped, false, false, nil
		}
		return candidate, true, false, nil
	}

	// 1. Records.
	newest, err := s.Runs(ctx)
	if err != nil {
		return stats, err
	}
	runIDs := make([]string, 0, len(newest))
	for id := range newest {
		runIDs = append(runIDs, id)
	}
	sort.Strings(runIDs)
	for _, id := range runIDs {
		gen := newest[id]
		rec, _, err := s.readRecordPublic(ctx, id, gen)
		if err != nil {
			return stats, fmt.Errorf("rewrap: record %s: %w", id, err)
		}
		if !rec.v2 || rec.State == RecordDestroyed {
			continue
		}
		fresh, needsRewrite, stillOld, err := resolveWrapped(rec.Tenant, rec.Run, rec.WrappedKey)
		if err != nil {
			return stats, fmt.Errorf("rewrap: record %s: %w", id, err)
		}
		if stillOld {
			stats.OldKeysRemaining++
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("record %s gen %d still under retired TK version", id, gen))
			continue
		}
		if !needsRewrite {
			stats.RecordsCurrent++
			continue
		}
		if rec.State == RecordRunning || rec.State == RecordForked {
			stats.RecordsRunning++
			stats.OldKeysRemaining++
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("run %s is %s; push re-wrapped key to holder", id, rec.State))
			continue
		}
		opened, err := s.readRecordCustody(ctx, id, gen, true)
		if errors.Is(err, ErrNeedKey) {
			stats.RecordsNeedKey++
			stats.OldKeysRemaining++
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("run %s hold key %s not present on this host", id, rec.KID))
			continue
		}
		if err != nil {
			return stats, fmt.Errorf("rewrap: open record %s: %w", id, err)
		}
		hold, wErr := opened.hold.withWrapped(fresh)
		opened.hold.Zero()
		if wErr != nil {
			return stats, fmt.Errorf("rewrap: record %s: %w", id, wErr)
		}
		next := *opened.record
		next.Generation = gen + 1
		if err := s.stampRecord(&next, rec.Owner); err != nil {
			hold.Zero()
			return stats, err
		}
		pub := RecordPublicV2{
			Version: EnvelopeVersionV2, Tenant: next.Tenant, Run: next.Run, KID: hold.KID,
			Generation: next.Generation, State: next.State, Owner: next.Owner,
			WrittenAt: next.WrittenAt, Snapshot: next.Snapshot, MemorySnapshot: next.MemorySnapshot, Write: next.Write,
		}
		pubBytes, err := json.Marshal(pub)
		if err != nil {
			hold.Zero()
			return stats, err
		}
		sealedBytes, err := json.Marshal(RecordSealedV2{Payload: next.Payload})
		if err != nil {
			hold.Zero()
			return stats, err
		}
		sealed, err := SealV2(s.keys, kindRecord, recordName(next.Run, next.Generation), pubBytes, &hold, sealedBytes)
		hold.Zero()
		if err != nil {
			return stats, err
		}
		if err := s.settleRotated(ctx, &next, sealed); err != nil {
			if errors.Is(err, ErrConflict) {
				stats.RecordsConflicted++
				stats.OldKeysRemaining++
				stats.Reasons = append(stats.Reasons, fmt.Sprintf("run %s record conflicted during rewrap", id))
				continue
			}
			return stats, err
		}
		_ = s.DeleteOlderRecords(ctx, id, next.Generation)
		stats.Records++
	}

	// 2. Manifests (and condemned copies).
	listed := map[string]bool{}
	var ids []string
	prefix := s.prefix + "snap/"
	err = s.objects.Walk(ctx, prefix, func(object s3.Object) error {
		rest, ok := strings.CutPrefix(object.Key, prefix)
		if !ok {
			return nil
		}
		if id, name, ok := strings.Cut(rest, "/"); ok && (name == "manifest" || name == condemnedName) && validID(id) && !IsBaseID(id) && !listed[id] {
			listed[id] = true
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		return stats, err
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := s.Pin(ctx, id); err != nil {
			return stats, fmt.Errorf("rewrap: pin %s: %w", id, err)
		}
		if copied, err := s.objects.Get(ctx, s.condemnedKey(id), maxSmallObject); err == nil {
			if v, vErr := InspectEnvelopeVersion(copied); vErr == nil && v == EnvelopeVersionV2 {
				if opened, oErr := OpenPublicV2(s.keys, kindManifest, id, copied); oErr == nil {
					mp := opened.Manifest()
					_, needs, stillOld, _ := resolveWrapped(mp.Tenant, mp.Run, opened.WrappedKey)
					if needs || stillOld {
						stats.ManifestsSkipped++
						stats.OldKeysRemaining++
						stats.Reasons = append(stats.Reasons, fmt.Sprintf("condemned copy of %s still uses old TK version", id))
						continue
					}
				}
			}
		} else if !errors.Is(err, s3.ErrNotFound) {
			return stats, fmt.Errorf("rewrap: condemned copy %s: %w", id, err)
		}

		stored, etag, err := s.objects.GetWithETag(ctx, s.manifestKey(id), maxSmallObject)
		if errors.Is(err, s3.ErrNotFound) {
			continue
		}
		if err != nil {
			return stats, fmt.Errorf("rewrap: read manifest %s: %w", id, err)
		}
		v, err := InspectEnvelopeVersion(stored)
		if err != nil || v != EnvelopeVersionV2 {
			continue
		}
		opened, err := OpenPublicV2(s.keys, kindManifest, id, stored)
		if err != nil {
			return stats, fmt.Errorf("rewrap: manifest %s: %w", id, err)
		}
		mp := opened.Manifest()
		fresh, needsRewrite, stillOld, err := resolveWrapped(mp.Tenant, mp.Run, opened.WrappedKey)
		if err != nil {
			return stats, fmt.Errorf("rewrap: manifest %s: %w", id, err)
		}
		if stillOld {
			stats.ManifestsSkipped++
			stats.OldKeysRemaining++
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("manifest %s still under retired TK version", id))
			continue
		}
		if !needsRewrite {
			stats.ManifestsCurrent++
			continue
		}
		whole := manifestOfPublic(&opened)
		if err := s.checkChunks(ctx, whole); err != nil {
			if errors.Is(err, ErrIncomplete) {
				stats.ManifestsSkipped++
				stats.OldKeysRemaining++
				stats.Reasons = append(stats.Reasons, fmt.Sprintf("manifest %s has missing chunks", id))
				continue
			}
			return stats, fmt.Errorf("rewrap: check chunks %s: %w", id, err)
		}
		rewritten, err := rewriteEnvelopeKey(s.keys, kindManifest, id, stored, &opened, fresh)
		if err != nil {
			return stats, fmt.Errorf("rewrap: rewrite manifest %s: %w", id, err)
		}
		ours, err := s.putManifest(ctx, id, rewritten, etag)
		if err != nil {
			return stats, fmt.Errorf("rewrap: put manifest %s: %w", id, err)
		}
		if !ours {
			stats.ManifestsSkipped++
			stats.OldKeysRemaining++
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("manifest %s changed during rewrap (412)", id))
			continue
		}
		// Post-write check matching Rotate's safety guarantees.
		var rStats RotateStats
		if err := s.afterManifestWrite(ctx, id, whole, rewritten, &rStats); err != nil {
			return stats, err
		}
		if rStats.ManifestsSkipped > 0 {
			stats.ManifestsSkipped++
			stats.OldKeysRemaining++
			stats.Reasons = append(stats.Reasons, fmt.Sprintf("manifest %s changed after rewrap write", id))
			continue
		}
		stats.Manifests++
	}
	return stats, nil
}

// rewriteEnvelopeKey replaces EnvelopeV2.Key with newWrapped (which is bound
// in neither the public nor sealed AAD), and if the public section is under a
// previous FMK also re-seals the public section under fmk's current key in the
// same atomic write.
func rewriteEnvelopeKey(fmk *Keyring, kind, name string, stored []byte, opened *OpenedPublicV2, newWrapped string) ([]byte, error) {
	if _, err := ParseWrappedHoldKey(newWrapped); err != nil {
		return nil, err
	}
	base := stored
	if opened.FMKID != fmk.id {
		var err error
		base, err = resealPublic(fmk, kind, name, opened)
		if err != nil {
			return nil, err
		}
	}
	var env EnvelopeV2
	if err := decodeJSON(base, &env, true); err != nil {
		return nil, fmt.Errorf("%w: rewrite envelope %s %s: %v", ErrCorrupt, kind, name, err)
	}
	env.Key = newWrapped
	return json.Marshal(env)
}
