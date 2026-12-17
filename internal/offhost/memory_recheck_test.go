package offhost

// Tests of the fourth pass of the key-custody review (PR #30), kept in
// the repository's words. Each failed before its fix.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/s3"
)

// twoHostFleet is two hosts of one fleet on one bucket in local key
// custody, host B reading through a faulty layer a test hooks.
type twoHostFleet struct {
	ctx          context.Context
	objs         *offhosttest.Memory
	faulty       *offhosttest.Faulty
	hostA, hostB *Store
	src          *LocalKeySource
	writes       atomic.Int32
}

func newTwoHostFleet(t *testing.T) *twoHostFleet {
	t.Helper()
	objs := offhosttest.NewMemory()
	hostA, fmk, src := newCustodyMemoryStore(t, objs)
	faulty := offhosttest.NewFaulty(objs)
	hostB := NewStore(faulty, "fleet", fmk, quiet())
	hostB.ChunkBytes, hostB.Parallel = 4096, 2
	hostB.conditional, hostB.conditionalPutMatch, hostB.conditionalDeleteMatch = true, true, true
	hostB.SetKeySource(src)
	return &twoHostFleet{ctx: context.Background(), objs: objs, faulty: faulty, hostA: hostA, hostB: hostB, src: src}
}

func (f *twoHostFleet) mint(t *testing.T) HoldKey {
	t.Helper()
	key, err := f.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Zero)
	return key
}

func (f *twoHostFleet) kid(t *testing.T, id string) string {
	t.Helper()
	manifest, _, err := f.hostA.Manifest(f.ctx, id)
	if err != nil {
		t.Fatalf("manifest %s: %v", id, err)
	}
	return manifest.KID
}

func (f *twoHostFleet) recordKID(t *testing.T) string {
	t.Helper()
	record, _, err := f.hostA.LatestPublic(f.ctx, revRun)
	if err != nil {
		t.Fatal(err)
	}
	return record.KID
}

func (f *twoHostFleet) underOneKey(t *testing.T) bool {
	t.Helper()
	return f.recordKID(t) == f.kid(t, revMem) && f.recordKID(t) == f.kid(t, revDisk)
}

// Two hosts each re-keying one stop with its own key, neither cut short.
// Host B has read the stop's two manifests; host A then re-keys the whole
// stop. B's pair's pass takes the image from under A's key to B's, and B's
// read of the disk snapshot answers conflicted. That conflict is followed
// once too: B's one call ends with the three under B's key, and the resume
// the record leads gets the image. (Only the pair's conflict used to be
// followed, and the stop rested with its record and disk under A's key and
// its image under B's.)
func TestAConflictOnTheAskedForSnapshotAfterItsPairMovedIsFollowedOnce(t *testing.T) {
	f := newTwoHostFleet(t)
	k1, kA, kB := f.mint(t), f.mint(t), f.mint(t)
	memory := "memory-that-is-whole-throughout"
	uploaded := memoryStop(t, f.hostA, &k1, revRun, revDisk, revMem, memory)

	var once sync.Once
	firstChunk := f.hostB.chunkKey(revMem, uploaded.Attempt, 0)
	f.faulty.Set(func(fy *offhosttest.Faulty) {
		fy.GetErr = func(key string) error {
			if key != firstChunk {
				return nil
			}
			once.Do(func() {
				res, err := f.hostA.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kA, Grace: time.Hour})
				if err != nil || res.Status != RekeyDone || res.OldKeysRemaining != 0 {
					t.Errorf("host A's whole pass: %v, %+v", err, res)
				}
			})
			return nil
		}
	})
	res, err := f.hostB.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kB, Grace: time.Hour})
	if err != nil {
		t.Fatalf("host B's pass: %v", err)
	}
	if !f.underOneKey(t) || f.kid(t, revDisk) != kB.KID {
		t.Fatalf("host B answered %s: the stop rests with its record under %s, its disk under %s and its image under %s (B's key %s)",
			res.Status, f.recordKID(t), f.kid(t, revDisk), f.kid(t, revMem), kB.KID)
	}
	svc := NewService(f.hostA, newPool(), Config{Daemon: "host-a"}, quiet())
	var got bytes.Buffer
	if err := svc.DownloadMemory(f.ctx, run.DownloadMemoryRequest{
		ID: revMem, Run: revRun, DiskID: revDisk, Tenant: "acme",
		ExpectKID: f.recordKID(t), ExpectStreamSHA256: uploaded.StreamSHA256,
	}, &got); err != nil || got.String() != memory {
		t.Fatalf("the resume the record leads: %v, %q", err, got.String())
	}
}

// An image that cannot be used, asked for by itself: its disk snapshot
// moves first, and the image then cannot be. The record moves to the disk
// snapshot's key all the same, as when the disk snapshot was what was
// asked for. A bulk pass by key ID then leaves the disk snapshot where it
// stands: the image's pass moves under the key it is under already, and
// nothing is transcoded again. (The record used to stay under the old key
// with its disk under another, and every later pass moved the disk to one
// more key.)
func TestAnImageThatCannotBeUsedAskedForByItselfMovesTheRecordWithItsDisk(t *testing.T) {
	breakImage := func(t *testing.T, r *keyRig, hold *HoldKey) {
		t.Helper()
		uploaded := memoryStop(t, r.store, hold, revRun, revDisk, revMem, "memory")
		if err := r.objs.Delete(r.ctx, r.store.chunkKey(revMem, uploaded.Attempt, 0)); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("the single route", func(t *testing.T) {
		r := newKeyRig(t)
		k1, err := r.src.Mint("acme", revRun)
		if err != nil {
			t.Fatal(err)
		}
		defer k1.Zero()
		k2, err := r.src.Mint("acme", revRun)
		if err != nil {
			t.Fatal(err)
		}
		defer k2.Zero()
		breakImage(t, r, &k1)
		res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revMem, NewHold: &k2, Grace: time.Hour})
		if err != nil || res.Status != RekeyPending || res.Left != revMem || res.LeftRemaining != 1 || res.OldKeysRemaining != 1 {
			t.Fatalf("asked for the image: %+v, %v", res, err)
		}
		if r.kid(t, revDisk) != k2.KID || r.record(t, revRun).KID != k2.KID || r.kid(t, revMem) != k1.KID {
			t.Fatalf("disk %s, record %s, image %s: want the disk and the record under %s and the image left under %s",
				r.kid(t, revDisk), r.record(t, revRun).KID, r.kid(t, revMem), k2.KID, k1.KID)
		}
	})
	t.Run("a bulk pass by key ID, three times", func(t *testing.T) {
		r := newKeyRig(t)
		k1, err := r.src.Mint("acme", revRun)
		if err != nil {
			t.Fatal(err)
		}
		defer k1.Zero()
		breakImage(t, r, &k1)
		for pass := 1; pass <= 3; pass++ {
			before := r.kid(t, revDisk)
			stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			if pass > 1 && r.kid(t, revDisk) != before {
				t.Errorf("pass %d: the disk snapshot, off the old key since the first pass, was transcoded again (%s -> %s)", pass, before, r.kid(t, revDisk))
			}
			if r.kid(t, revDisk) == k1.KID || r.record(t, revRun).KID != r.kid(t, revDisk) {
				t.Errorf("pass %d: the record is under %s and its disk snapshot under %s (old key %s)", pass, r.record(t, revRun).KID, r.kid(t, revDisk), k1.KID)
			}
			// One object is under the old key: the image, which cannot be used.
			if stats.OldKeysRemaining != 1 || stats.Unusable != 1 {
				t.Errorf("pass %d: %+v", pass, stats)
			}
		}
	})
}

// A collection mid-decision on either half of a stop holds the whole stop
// where it is, and a bulk pass by key ID counts what is under the old key
// once: the disk snapshot, the image and the record. (The asked-for half
// moved while its pair was pending, and the image was counted twice.)
func TestAPendingPairHoldsTheStopAndIsCountedOnce(t *testing.T) {
	for _, condemned := range []string{revDisk, revMem} {
		t.Run("a pending condemnation on "+condemned[6:9], func(t *testing.T) {
			r := newKeyRig(t)
			k1, err := r.src.Mint("acme", revRun)
			if err != nil {
				t.Fatal(err)
			}
			defer k1.Zero()
			memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
			r.objs.SetRaw(r.store.condemnedKey(condemned), r.objs.Raw(r.store.manifestKey(condemned)))
			stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			for id, kid := range map[string]string{"disk": r.kid(t, revDisk), "image": r.kid(t, revMem), "record": r.record(t, revRun).KID} {
				if kid != k1.KID {
					t.Errorf("with a decision pending on %s, the %s moved to %s", condemned[6:9], id, kid)
				}
			}
			if stats.OldKeysRemaining != 3 {
				t.Errorf("three objects are under the old key and the bulk pass counts %d: %q", stats.OldKeysRemaining, stats.Reasons)
			}
			if stats.LegacyRemaining != 0 {
				t.Errorf("all remaining objects are v2, but the bulk pass counted %d legacy objects", stats.LegacyRemaining)
			}
		})
	}
}

// A record left under the old key whose snapshot's manifest is gone: one
// object is under the old key, the record. It is counted once, and the
// snapshot that is not there is not one that cannot be used.
func TestALaggingRecordWhoseSnapshotIsGoneIsCountedOnce(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	if _, err := r.store.UploadV2(r.ctx, Manifest{ID: revDisk, Purpose: PurposeStop, Run: revRun, Tenant: "acme", GUID: "42"}, &k1, strings.NewReader("disk")); err != nil {
		t.Fatal(err)
	}
	if err := r.store.AdvanceV2(r.ctx, Record{
		Run: revRun, Generation: 1, State: RecordStopped, Tenant: "acme",
		Snapshot: revDisk, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-a", false); err != nil {
		t.Fatal(err)
	}
	r.objs.Remove(r.store.manifestKey(revDisk))
	stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil || stats.OldKeysRemaining != 1 || stats.Unusable != 0 {
		t.Fatalf("one record is under the old key and no manifest stands: %v, counted %d, unusable %d, %q", err, stats.OldKeysRemaining, stats.Unusable, stats.Reasons)
	}
}

// A running record under the old key that names no snapshot (a run never
// stopped) is counted once: there is nothing to pass over for it.
func TestARunningRecordNamingNoSnapshotIsCounted(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	if err := r.store.AdvanceV2(r.ctx, Record{
		Run: revRun, Generation: 1, State: RecordRunning, Tenant: "acme",
		Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-b", false); err != nil {
		t.Fatalf("such a record cannot be written: %v", err)
	}
	stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil || stats.OldKeysRemaining != 1 || len(stats.Reasons) != 1 || !strings.Contains(stats.Reasons[0], "running") {
		t.Fatalf("a running record is under the old key and the pass by that key ID: %v, %+v", err, stats)
	}
}

// A cut at every step hook of a pass over a stop, asked for by either
// half; then the same call again, and then a bulk pass by key ID twice.
// Each converges with the three under one key, and every answer on the way
// counts what is under the old key, and no more than the leftover attempts
// awaiting collection.
func TestEveryInterruptionOfARekeyConverges(t *testing.T) {
	cut := errors.New("cut")
	for _, asked := range []string{revDisk, revMem} {
		for step := 1; step <= 7; step++ {
			t.Run(fmt.Sprintf("asked for %s, cut at %d", asked[6:9], step), func(t *testing.T) {
				r := newKeyRig(t)
				k1, err := r.src.Mint("acme", revRun)
				if err != nil {
					t.Fatal(err)
				}
				defer k1.Zero()
				k2, err := r.src.Mint("acme", revRun)
				if err != nil {
					t.Fatal(err)
				}
				defer k2.Zero()
				memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
				first := RekeySnapshotRequest{ID: asked, NewHold: &k2, Grace: time.Hour, StepHook: func(s int) error {
					if s == step {
						return cut
					}
					return nil
				}}
				if _, err := r.store.RekeySnapshot(r.ctx, first); !errors.Is(err, cut) {
					t.Fatalf("the cut pass: %v", err)
				}
				state := func() string {
					return fmt.Sprintf("disk %s, image %s, record %s (old %s, new %s)", r.kid(t, revDisk), r.kid(t, revMem), r.record(t, revRun).KID, k1.KID, k2.KID)
				}
				converged := func(what string) {
					t.Helper()
					if r.kid(t, revDisk) != r.kid(t, revMem) || r.record(t, revRun).KID != r.kid(t, revDisk) {
						t.Fatalf("%s: did not converge: %s", what, state())
					}
				}
				res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: asked, NewHold: &k2, Grace: time.Hour})
				if err != nil {
					t.Fatalf("the same call again: %v", err)
				}
				converged("after the same call again")
				leftover := strings.Contains(res.Reason, "leftover")
				if (res.OldKeysRemaining != 0) != leftover {
					t.Errorf("the same call again answered remaining %d (%q) with nothing under the old key but %d leftover attempts", res.OldKeysRemaining, res.Reason, map[bool]int{true: 1, false: 0}[leftover])
				}
				for pass := 1; pass <= 2; pass++ {
					stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
					if err != nil {
						t.Fatalf("bulk pass %d: %v", pass, err)
					}
					converged(fmt.Sprintf("after bulk pass %d", pass))
					leftovers := 0
					for _, reason := range stats.Reasons {
						if strings.Contains(reason, "leftover") {
							leftovers++
						}
					}
					if stats.OldKeysRemaining != leftovers {
						t.Errorf("bulk pass %d: counted %d with nothing under the old key but %d leftover attempts: %q", pass, stats.OldKeysRemaining, leftovers, stats.Reasons)
					}
				}
			})
		}
	}
}

// The re-key locks: an entry is never removed while held, two holders of
// one object's lock never overlap, and the table is empty when nobody
// holds anything.
func TestRekeyLocksCountTheirHolders(t *testing.T) {
	r := newKeyRig(t)
	var inside atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				var unlock func()
				switch (g + i) % 3 {
				case 0:
					unlock = r.store.lockRekey("a")
				case 1:
					u, ok := r.store.tryLockRekey("a")
					if !ok {
						continue
					}
					unlock = u
				default:
					unlock = r.store.lockRekeyPair("b", "a")
				}
				if inside.Add(1) != 1 {
					t.Error("two holders of one object's re-key lock")
				}
				inside.Add(-1)
				unlock()
			}
		}(g)
	}
	wg.Wait()
	r.store.rekeyMu.Lock()
	defer r.store.rekeyMu.Unlock()
	if len(r.store.rekeyLocks) != 0 {
		t.Errorf("entries left in the lock table: %d", len(r.store.rekeyLocks))
	}
}

// A pair's manifest that is gone right after the pair's own swap is a
// failure that stops the whole re-key: it is not a snapshot that cannot be
// used (which would let the asked-for snapshot and the record move on,
// naming a pair that is not there). Nothing of the asked-for snapshot
// moves, and the record stays.
func TestAPairWhoseManifestVanishesAfterItsSwapStopsTheWholeRekey(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	local, fmk, src := newCustodyMemoryStore(t, objs)
	k1, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k1.Zero)
	k2, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k2.Zero)
	memoryStop(t, local, &k1, revRun, revDisk, revMem, "memory")
	faulty := offhosttest.NewFaulty(objs)
	host := NewStore(faulty, "fleet", fmk, quiet())
	host.ChunkBytes, host.Parallel = 4096, 2
	host.conditional, host.conditionalPutMatch, host.conditionalDeleteMatch = true, true, true
	host.SetKeySource(src)
	// Once the pair's manifest is swapped, the next read of it (the pass
	// reads it back after its swap) answers not found.
	var swapped atomic.Bool
	faulty.Set(func(f *offhosttest.Faulty) {
		f.AfterPut = func(key string) error {
			if key == host.manifestKey(revMem) {
				swapped.Store(true)
			}
			return nil
		}
		f.GetErr = func(key string) error {
			if key == host.manifestKey(revMem) && swapped.Load() {
				return s3.ErrNotFound
			}
			return nil
		}
	})
	_, err = host.RekeySnapshot(ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour})
	if err == nil || !strings.Contains(err.Error(), "verify swapped manifest") {
		t.Fatalf("a pair whose manifest is gone after its swap: %v", err)
	}
	if disk, _, err := local.Manifest(ctx, revDisk); err != nil || disk.KID != k1.KID {
		t.Errorf("the disk snapshot moved to %s while its image is not there (%v)", disk.KID, err)
	}
	if record, _, err := local.LatestPublic(ctx, revRun); err != nil || record.KID != k1.KID {
		t.Errorf("the record moved to %s while the image it names is not there (%v)", record.KID, err)
	}
}

// A key the pass was given under the memory image's ID is taken for a
// lagging record as one given under its disk snapshot's ID is.
func TestAKeyGivenUnderTheImageIDMovesALaggingRecord(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	local, fmk, src := newCustodyMemoryStore(t, objs)
	k1, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k1.Zero)
	k2, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k2.Zero)
	memoryStop(t, local, &k1, revRun, revDisk, revMem, "memory")
	cut := errors.New("cut")
	if _, err := local.RekeySnapshot(ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour, StepHook: func(step int) error {
		if step == 7 {
			return cut
		}
		return nil
	}}); !errors.Is(err, cut) {
		t.Fatal(err)
	}
	pushed := custodyStore(t, objs, fmk, pushedSource(t, k1), true)
	stats, err := pushed.RekeyBulk(ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, NewKeys: map[string]HoldKey{revMem: k2}, Grace: time.Hour})
	record, _, rErr := local.LatestPublic(ctx, revRun)
	if err != nil || rErr != nil || stats.OldKeysRemaining != 0 || record.KID != k2.KID {
		t.Fatalf("given the objects' key under the image's ID: %v, %+v, record %s want %s", err, stats, record.KID, k2.KID)
	}
}

// A pass asked for the image, cut after the image's manifest was swapped
// and before its old attempt was deleted: the disk snapshot and the image
// are under the new key, with an old, unnamed attempt of the image left,
// and the record under the old key. A bulk pass by key ID goes by the
// record through the disk snapshot, finds the image under the key with
// that leftover, and moves the record at once: the leftover is said, and
// awaits collection. (It was taken for an image still under the old key,
// and held the record back on every pass until a collection had aged it
// out.)
func TestALeftoverAttemptOfThePairHoldsTheRecordBackNoLonger(t *testing.T) {
	r := newKeyRig(t)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	r.store.now = func() time.Time { return clock }
	r.objs.Now = func() time.Time { return clock }
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	k2, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Zero()
	memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	cut := errors.New("cut")
	if _, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revMem, NewHold: &k2, Grace: time.Hour, StepHook: func(step int) error {
		if step == 6 {
			return cut
		}
		return nil
	}}); !errors.Is(err, cut) {
		t.Fatal(err)
	}
	if r.kid(t, revDisk) != k2.KID || r.kid(t, revMem) != k2.KID || r.record(t, revRun).KID != k1.KID {
		t.Fatalf("after the cut: disk %s, image %s, record %s", r.kid(t, revDisk), r.kid(t, revMem), r.record(t, revRun).KID)
	}
	stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if r.record(t, revRun).KID != k2.KID {
		t.Fatalf("both objects are under the new key and the bulk pass by key ID leaves the record under the old one: %q", stats.Reasons)
	}
	// One old attempt of the image is still under the old key, and is said.
	if stats.OldKeysRemaining != 1 || len(stats.Reasons) != 1 || !strings.Contains(stats.Reasons[0], "leftover") {
		t.Fatalf("after the bulk pass: %+v", stats)
	}
	for round := 1; round <= 2; round++ {
		clock = clock.Add(2 * time.Hour)
		if _, err := r.store.Collect(r.ctx, time.Hour); err != nil {
			t.Fatalf("collect: %v", err)
		}
	}
	stats, err = r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil || stats.OldKeysRemaining != 0 {
		t.Fatalf("after two collections past the grace: %v, %+v", err, stats)
	}
}

// ---- The fifth pass of the key-custody review. Each failed before its
// fix; the first is the blocker that pass found in the fourth pass's.

func fifthPassState(t *testing.T, r *keyRig, names map[string]string) string {
	t.Helper()
	name := func(kid string) string {
		if s, ok := names[kid]; ok {
			return s
		}
		return "another key " + kid[:6]
	}
	return fmt.Sprintf("disk under %s, image under %s, record under %s", name(r.kid(t, revDisk)), name(r.kid(t, revMem)), name(r.record(t, revRun).KID))
}

// A bulk pass that is not by key ID (by tenant, or by a list of snapshot
// IDs) moves off every key its targets are under, a stop with a memory
// image included. (A rule that gave a pass "the key its other half stands
// under, when that is not one this pass retires" was asked with no key
// IDs at all: each half was given its own key, answered "already", and the
// pass said nothing remained.)
func TestABulkPassNotByKeyIDReKeysAStopWithAnImage(t *testing.T) {
	const plainRun, plainDisk = "01JREVR0000000000000000002", "01jrevrdsk0000000000000002"
	for name, opts := range map[string]RekeyBulkOptions{
		"by tenant":       {Tenant: "acme"},
		"by snapshot IDs": {Snapshots: []string{revDisk, revMem, plainDisk}},
		"by one snapshot": {Snapshots: []string{revDisk}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newKeyRig(t)
			k1, err := r.src.Mint("acme", revRun)
			if err != nil {
				t.Fatal(err)
			}
			defer k1.Zero()
			memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
			p1, err := r.src.Mint("acme", plainRun)
			if err != nil {
				t.Fatal(err)
			}
			defer p1.Zero()
			if _, err := r.store.UploadV2(r.ctx, Manifest{ID: plainDisk, Purpose: PurposeStop, Run: plainRun, Tenant: "acme", GUID: "43"}, &p1, strings.NewReader("disk")); err != nil {
				t.Fatal(err)
			}
			if err := r.store.AdvanceV2(r.ctx, Record{Run: plainRun, Generation: 1, State: RecordStopped, Tenant: "acme", Snapshot: plainDisk,
				Payload: json.RawMessage(`{"id":"` + plainRun + `"}`)}, &p1, "host-a", false); err != nil {
				t.Fatal(err)
			}
			opts.Grace = time.Hour
			stats, err := r.store.RekeyBulk(r.ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			if r.kid(t, revDisk) == k1.KID || r.kid(t, revMem) == k1.KID || r.record(t, revRun).KID == k1.KID {
				t.Errorf("the bulk pass answered remaining %d and left the stop with an image where it was: %s", stats.OldKeysRemaining,
					fifthPassState(t, r, map[string]string{k1.KID: "the OLD key"}))
			}
			if slices.Contains(opts.Snapshots, plainDisk) && r.kid(t, plainDisk) == p1.KID {
				t.Errorf("the stop without an image, listed, was left under its old key")
			}
		})
	}
}

// A failure of this host's own new attempt (a chunk of it is not there
// once written) is not an image that cannot be read as it stands: the
// whole re-key stops, and the record stays with the sound image. (The
// disk snapshot moved first, as the rule says; a retry finishes it.)
func TestAFailureOfThisHostsOwnNewAttemptIsNotAnImageThatCannotBeUsed(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	local, fmk, src := newCustodyMemoryStore(t, objs)
	k1, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	k2, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Zero()
	uploaded := memoryStop(t, local, &k1, revRun, revDisk, revMem, "memory")
	faulty := offhosttest.NewFaulty(objs)
	host := NewStore(faulty, "fleet", fmk, quiet())
	host.ChunkBytes, host.Parallel = 4096, 2
	host.conditional, host.conditionalPutMatch, host.conditionalDeleteMatch = true, true, true
	host.SetKeySource(src)
	// A chunk of the image's NEW attempt is gone right after it is written.
	imageDir := host.prefix + "snap/" + revMem + "/"
	faulty.Set(func(f *offhosttest.Faulty) {
		f.AfterPut = func(key string) error {
			if strings.HasPrefix(key, imageDir) && !strings.HasPrefix(key, imageDir+uploaded.Attempt+"/") && !strings.HasSuffix(key, "/manifest") && !strings.Contains(key, "pin") {
				objs.Remove(key)
			}
			return nil
		}
	})
	res, err := host.RekeySnapshot(ctx, RekeySnapshotRequest{ID: revMem, NewHold: &k2, Grace: time.Hour})
	image, _, mErr := local.Manifest(ctx, revMem)
	disk, _, dErr := local.Manifest(ctx, revDisk)
	record, _, _ := local.LatestPublic(ctx, revRun)
	if err == nil || res.Left != "" {
		t.Errorf("a sound image whose new attempt this host failed to write: %v, left %q (%q)", err, res.Left, res.Reason)
	}
	// The disk snapshot moved first, as the rule says; the record stays
	// with the image, and a retry of the same call brings the three together.
	if mErr != nil || dErr != nil || image.KID != k1.KID || record.KID != k1.KID {
		t.Errorf("disk %s, image %s, record %s: the record was to stay with the image under %s", disk.KID, image.KID, record.KID, k1.KID)
	}
}

// A disk snapshot that cannot be used is not an image. Asked for the
// image, the pass does not move it and the record on to a key the disk
// snapshot is not under; asked for the disk snapshot, it fails; by a bulk
// pass by key ID, nothing moves. The record stays with the disk snapshot.
func TestADiskSnapshotThatCannotBeUsedStopsTheWholeReKey(t *testing.T) {
	for _, asked := range []string{revDisk, revMem, "a bulk pass by key ID"} {
		t.Run("asked for "+asked, func(t *testing.T) {
			r := newKeyRig(t)
			k1, err := r.src.Mint("acme", revRun)
			if err != nil {
				t.Fatal(err)
			}
			defer k1.Zero()
			k2, err := r.src.Mint("acme", revRun)
			if err != nil {
				t.Fatal(err)
			}
			defer k2.Zero()
			memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
			disk, _, err := r.store.Manifest(r.ctx, revDisk)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.objs.Delete(r.ctx, r.store.chunkKey(revDisk, disk.Attempt, 0)); err != nil {
				t.Fatal(err)
			}
			if asked == revDisk || asked == revMem {
				if res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: asked, NewHold: &k2, Grace: time.Hour}); err == nil {
					t.Errorf("a pass over a stop whose disk snapshot cannot be used answered %s, %d remaining", res.Status, res.OldKeysRemaining)
				}
			} else {
				stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
				if err != nil || stats.OldKeysRemaining != 3 || stats.RecordsRewritten != 0 {
					t.Errorf("the bulk pass: %v, %+v", err, stats)
				}
			}
			if r.kid(t, revDisk) != k1.KID || r.kid(t, revMem) != k1.KID || r.record(t, revRun).KID != k1.KID {
				t.Errorf("something of the stop moved: %s", fifthPassState(t, r, map[string]string{k1.KID: "the OLD key", k2.KID: "the new key"}))
			}
		})
	}
}

// A pair under the new key with a leftover attempt is whole, and the
// leftover is said: asked for the other half while it is still under the
// old key, the answer gives its reason.
func TestALeftoverOfThePairIsSaid(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	local, fmk, src := newCustodyMemoryStore(t, objs)
	k1, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	k2, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Zero()
	uploaded := memoryStop(t, local, &k1, revRun, revDisk, revMem, "memory")
	faulty := offhosttest.NewFaulty(objs)
	host := NewStore(faulty, "fleet", fmk, quiet())
	host.ChunkBytes, host.Parallel = 4096, 2
	host.conditional, host.conditionalPutMatch, host.conditionalDeleteMatch = true, true, true
	host.SetKeySource(src)
	// The host dies as the pair's pass deletes the image's old attempt.
	died := errors.New("the host died")
	var dead bool
	oldChunk := host.chunkKey(revMem, uploaded.Attempt, 0)
	objs.SetFail(func(op, key string) error {
		if key == oldChunk && strings.HasPrefix(strings.ToLower(op), "delete") && !dead {
			dead = true
			return died
		}
		return nil
	})
	_, err = host.RekeySnapshot(ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour})
	if !dead {
		t.Skipf("the delete was not reached: %v", err)
	}
	objs.SetFail(nil)
	res, err := local.RekeySnapshot(ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour})
	if err != nil || res.OldKeysRemaining == 0 || res.Reason == "" {
		t.Errorf("the same call again: %v, %d remaining, reason %q", err, res.OldKeysRemaining, res.Reason)
	}
}

// A legacy pass counts each v1 object of a held stop: three are still v1,
// and LegacyRemaining is three.
func TestALegacyPassCountsEachV1Object(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, fmk, _ := newCustodyMemoryStore(t, objs)
	v1 := NewStore(objs, "fleet", fmk, quiet())
	v1.ChunkBytes = 4096
	key, err := fmk.NewKey(revRun)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v1.Upload(ctx, Manifest{ID: revDisk, Purpose: PurposeStop, Run: revRun, GUID: "42"}, key, strings.NewReader("disk-contents")); err != nil {
		t.Fatal(err)
	}
	if _, err := v1.Upload(ctx, Manifest{ID: revMem, Purpose: PurposeMemory, Run: revRun, DiskSnapshot: revDisk, GUID: "42"}, key, strings.NewReader("v1-memory")); err != nil {
		t.Fatal(err)
	}
	if err := v1.Advance(ctx, Record{Run: revRun, Generation: 1, State: RecordStopped, Snapshot: revDisk, MemorySnapshot: revMem,
		Payload: json.RawMessage(`{"id":"` + revRun + `","state":"stopped"}`)}, key, "host-a", false); err != nil {
		t.Fatal(err)
	}
	for _, condemned := range []string{revMem, revDisk} {
		objs.SetRaw(store.condemnedKey(condemned), objs.Raw(store.manifestKey(condemned)))
		stats, err := store.RekeyBulk(ctx, RekeyBulkOptions{Legacy: true, Tenants: map[string]string{revRun: "acme"}, Grace: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		v1Left := 0
		gen, _ := store.newest(ctx, revRun)
		for _, k := range []string{store.manifestKey(revDisk), store.manifestKey(revMem), store.recordKey(revRun, gen)} {
			if v, _ := InspectEnvelopeVersion(objs.Raw(k)); v == envelopeVersion {
				v1Left++
			}
		}
		if v1Left != 3 || stats.LegacyRemaining != 3 || stats.OldKeysRemaining != 3 {
			t.Errorf("a decision pending on %s: %d objects are v1 and the pass counts LegacyRemaining %d, OldKeysRemaining %d", condemned[6:9], v1Left, stats.LegacyRemaining, stats.OldKeysRemaining)
		}
		objs.Remove(store.condemnedKey(condemned))
	}
}

// A conflict met again in the whole second pass is answered as a
// conflict: the stop is then under two keys, and the caller retries.
func TestAConflictInTheSecondPassIsAnsweredConflicted(t *testing.T) {
	f := newTwoHostFleet(t)
	k1, kA, kB, kC := f.mint(t), f.mint(t), f.mint(t), f.mint(t)
	memoryStop(t, f.hostA, &k1, revRun, revDisk, revMem, "memory-that-is-whole-throughout")
	var mu sync.Mutex
	steps := map[int]int{}
	hook := func(step int) error {
		mu.Lock()
		steps[step]++
		n := steps[step]
		mu.Unlock()
		// Before B transcodes the asked-for disk snapshot (its manifest is
		// read, its pair is moved), another host moves the whole stop.
		if step == 2 && n <= 2 {
			key := &kA
			if n == 2 {
				key = &kC
			}
			if res, err := f.hostA.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: key, Grace: time.Hour}); err != nil || res.Status != RekeyDone {
				t.Errorf("the other host's pass %d: %v %+v", n, err, res)
			}
		}
		return nil
	}
	res, err := f.hostB.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kB, Grace: time.Hour, StepHook: hook})
	if err != nil {
		t.Fatal(err)
	}
	if !f.underOneKey(t) && res.Status != RekeyConflicted {
		t.Errorf("the stop rests under two keys and host B answered %q, %d remaining", res.Status, res.OldKeysRemaining)
	}
}

// A bulk pass by tenant in pushed key custody, on a host that holds the
// stop's key and is given no replacement: nothing moves, and what remains
// is said.
func TestABulkPassByTenantInPushedModeGivenNoKeySaysWhatRemains(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	local, fmk, src := newCustodyMemoryStore(t, objs)
	k1, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, local, &k1, revRun, revDisk, revMem, "memory")
	pushed := custodyStore(t, objs, fmk, pushedSource(t, k1), true)
	stats, err := pushed.RekeyBulk(ctx, RekeyBulkOptions{Tenant: "acme", Grace: time.Hour})
	disk, _, _ := local.Manifest(ctx, revDisk)
	if disk.KID != k1.KID {
		t.Fatalf("the disk snapshot moved to %s with no replacement key given", disk.KID)
	}
	if err == nil && stats.OldKeysRemaining == 0 {
		t.Errorf("nothing moved, no key was asked for, and nothing is said to remain: %+v", stats)
	}
}

func TestUnusableImageDoesNotReuseItsOwnKey(t *testing.T) {
	r := newKeyRig(t)
	key, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	image := memoryStop(t, r.store, &key, revRun, revDisk, revMem, "memory")
	if err := r.objs.Delete(r.ctx, r.store.chunkKey(revMem, image.Attempt, 0)); err != nil {
		t.Fatal(err)
	}
	if hold, ok := r.store.unusableImageDiskKey(r.ctx, rekeyTarget{id: revMem}); ok {
		hold.Zero()
		t.Fatal("selected the disk key even though the image already uses it")
	}
}

// A pass by a newer key's ID moves nothing back under an older one. A
// pass from k0 to k1 was cut after the image moved; a pass by k1's key ID
// (k1 is to be retired) takes the image off k1, and not back to k0: the
// three end under one key that is neither.
func TestAPassByANewerKeysIDMovesNothingBackUnderAnOlderKey(t *testing.T) {
	r := newKeyRig(t)
	k0, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k0.Zero()
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, r.store, &k0, revRun, revDisk, revMem, "memory")
	cut := errors.New("cut")
	if _, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k1, Grace: time.Hour, StepHook: func(step int) error {
		if step == 2 {
			return cut
		}
		return nil
	}}); !errors.Is(err, cut) {
		t.Fatal(err)
	}
	if _, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour}); err != nil {
		t.Fatal(err)
	}
	image, record, disk := r.kid(t, revMem), r.record(t, revRun).KID, r.kid(t, revDisk)
	if image == k0.KID || image == k1.KID || image != record || image != disk {
		t.Errorf("after a pass by k1's key ID: %s", fifthPassState(t, r, map[string]string{k0.KID: "k0 (the older)", k1.KID: "k1 (retired)"}))
	}
}

// Both halves of a stop cannot be used: nothing moves, and the bulk pass
// counts the three objects under the old key, two of them unusable.
func TestABulkPassCountsAStopWhoseHalvesCannotBeUsed(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	image := memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	disk, _, _ := r.store.Manifest(r.ctx, revDisk)
	_ = r.objs.Delete(r.ctx, r.store.chunkKey(revDisk, disk.Attempt, 0))
	_ = r.objs.Delete(r.ctx, r.store.chunkKey(revMem, image.Attempt, 0))
	for pass := 1; pass <= 2; pass++ {
		stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
		if err != nil || stats.OldKeysRemaining != 3 || stats.Unusable != 2 || stats.RecordsRewritten != 0 {
			t.Errorf("pass %d: three under the old key, two of them unusable: %v, %+v", pass, err, stats)
		}
	}
}

// A held stop on the single route: three objects are under the old key
// (the disk snapshot, the image and the record), and the answer counts
// three.
func TestAHeldStopCountsItsRecordOnTheSingleRoute(t *testing.T) {
	for _, asked := range []string{revDisk, revMem} {
		r := newKeyRig(t)
		k1, err := r.src.Mint("acme", revRun)
		if err != nil {
			t.Fatal(err)
		}
		defer k1.Zero()
		k2, err := r.src.Mint("acme", revRun)
		if err != nil {
			t.Fatal(err)
		}
		defer k2.Zero()
		memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
		other := revMem
		if asked == revMem {
			other = revDisk
		}
		r.objs.SetRaw(r.store.condemnedKey(other), r.objs.Raw(r.store.manifestKey(other)))
		res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: asked, NewHold: &k2, Grace: time.Hour})
		if err != nil || res.OldKeysRemaining != 3 || res.RecordRemaining != 1 {
			t.Errorf("asked for %s: three objects are under the old key and the answer counts %d (record %d): %v", asked[6:9], res.OldKeysRemaining, res.RecordRemaining, err)
		}
	}
}

// Three passes at once over one stop, each with its own key. Host B's
// first pass conflicts (host A moved the stop); in its second, host C has
// moved the image and is transcoding the disk snapshot as B moves the
// image on to its own key; C then swaps the disk snapshot and moves the
// record, and B's read conflicts again. B is answered conflicted, and the
// stop rests under two keys; B's call made again brings the three
// together. (Said as a limit in AUDIT_OPEN.md: while such a pass is
// answered conflicted, nothing by an old key ID finds the stop.)
func TestThreePassesAtOnceOverOneStopConvergeWhenOneIsMadeAgain(t *testing.T) {
	f := newTwoHostFleet(t)
	hostC := NewStore(f.objs, "fleet", f.hostA.keys, quiet())
	hostC.ChunkBytes, hostC.Parallel = 4096, 2
	hostC.conditional, hostC.conditionalPutMatch, hostC.conditionalDeleteMatch = true, true, true
	hostC.SetKeySource(f.src)
	k1, kA, kB, kC := f.mint(t), f.mint(t), f.mint(t), f.mint(t)
	memoryStop(t, f.hostA, &k1, revRun, revDisk, revMem, "memory-that-is-whole-throughout")
	var mu sync.Mutex
	steps := map[int]int{}
	cAtStep2, release, cDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var cRes RekeySnapshotResult
	var cErr error
	hook := func(step int) error {
		mu.Lock()
		steps[step]++
		n := steps[step]
		mu.Unlock()
		switch {
		case step == 2 && n == 1:
			if res, err := f.hostA.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kA, Grace: time.Hour}); err != nil || res.Status != RekeyDone {
				t.Errorf("host A: %v %+v", err, res)
			}
		case step == 1 && n == 2:
			go func() {
				defer close(cDone)
				cRes, cErr = hostC.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kC, Grace: time.Hour, StepHook: func(s int) error {
					if s == 2 {
						close(cAtStep2)
						<-release
					}
					return nil
				}})
			}()
			<-cAtStep2
		case step == 2 && n == 2:
			close(release)
			<-cDone
		}
		return nil
	}
	res, err := f.hostB.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kB, Grace: time.Hour, StepHook: hook})
	if err != nil || cErr != nil || cRes.Status != RekeyDone {
		t.Fatalf("host B: %v; host C: %v %+v", err, cErr, cRes)
	}
	if f.underOneKey(t) {
		t.Fatalf("the three passes were to leave the stop under two keys (host B answered %q)", res.Status)
	}
	if res.Status != RekeyConflicted || res.OldKeysRemaining == 0 {
		t.Errorf("host B, its second pass conflicted with the stop under two keys, answered %q, %d remaining", res.Status, res.OldKeysRemaining)
	}
	res, err = f.hostB.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kB, Grace: time.Hour})
	if err != nil || res.OldKeysRemaining != 0 || !f.underOneKey(t) {
		t.Errorf("host B's call made again: %v, %d remaining; the three under one key: %t", err, res.OldKeysRemaining, f.underOneKey(t))
	}
}

// A call that mints its key mints one, a conflict's second pass included:
// the pair, moved under it by the first pass, is not transcoded again by
// the second. (Counted: the writes of the image's chunks.)
func TestACallThatMintsItsKeyMintsOneAcrossAConflictsSecondPass(t *testing.T) {
	f := newTwoHostFleet(t)
	k1, kA := f.mint(t), f.mint(t)
	uploaded := memoryStop(t, f.hostA, &k1, revRun, revDisk, revMem, "memory-that-is-whole-throughout")
	var once sync.Once
	firstChunk := f.hostB.chunkKey(revMem, uploaded.Attempt, 0)
	f.faulty.Set(func(fy *offhosttest.Faulty) {
		fy.GetErr = func(key string) error {
			if key != firstChunk {
				return nil
			}
			once.Do(func() {
				if res, err := f.hostA.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kA, Grace: time.Hour}); err != nil || res.Status != RekeyDone {
					t.Errorf("host A's whole pass: %v, %+v", err, res)
				}
			})
			return nil
		}
		fy.AfterPut = func(key string) error {
			// A chunk: snap/<image>/<attempt>/<index>.
			rest, ok := strings.CutPrefix(key, f.hostB.prefix+"snap/"+revMem+"/")
			if attempt, index, isChunk := strings.Cut(rest, "/"); ok && isChunk && len(attempt) == 16 && validIndex(index) {
				f.writes.Add(1)
			}
			return nil
		}
	})
	res, err := f.hostB.RekeySnapshot(f.ctx, RekeySnapshotRequest{ID: revDisk, Grace: time.Hour})
	if err != nil || res.Status != RekeyDone {
		t.Fatalf("host B's pass, given no key: %v, %s", err, res.Status)
	}
	if !f.underOneKey(t) || f.kid(t, revDisk) == k1.KID || f.kid(t, revDisk) == kA.KID {
		t.Fatalf("the stop rests with disk %s, image %s, record %s; want the three under B's minted key", f.kid(t, revDisk), f.kid(t, revMem), f.recordKID(t))
	}
	if got, want := int(f.writes.Load()), len(uploaded.Chunks); got != want {
		t.Errorf("the image's chunks were written %d times for %d chunks: the pair was transcoded again by the second pass", got, want)
	}
}

// What a pass says of a stop reaches the API's answer: the other half and
// what it left, the object that cannot be used and what it leaves, the
// record, and how many objects of a bulk pass cannot be used.
func TestWhatAPassSaysOfAStopReachesTheAPIsAnswer(t *testing.T) {
	for name, act := range map[string]func(t *testing.T, r *keyRig, svc *Service, k1 HoldKey) *run.RekeySnapshotResult{
		"a held stop": func(t *testing.T, r *keyRig, svc *Service, k1 HoldKey) *run.RekeySnapshotResult {
			// The image has a collection's pending decision on it.
			memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
			r.objs.SetRaw(r.store.condemnedKey(revMem), r.objs.Raw(r.store.manifestKey(revMem)))
			answer, err := svc.RekeySnapshot(r.ctx, revDisk, run.RekeySnapshotRequest{})
			if err != nil {
				t.Fatal(err)
			}
			if answer.Pair != revMem || answer.PairRemaining != 1 || answer.RecordRemaining != 1 || answer.OldKeysRemaining != 3 {
				t.Errorf("the API's answer for a held stop: %+v", answer)
			}
			return &answer
		},
		"a stop whose image cannot be used": func(t *testing.T, r *keyRig, svc *Service, k1 HoldKey) *run.RekeySnapshotResult {
			uploaded := memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
			if err := r.objs.Delete(r.ctx, r.store.chunkKey(revMem, uploaded.Attempt, 0)); err != nil {
				t.Fatal(err)
			}
			answer, err := svc.RekeySnapshot(r.ctx, revDisk, run.RekeySnapshotRequest{})
			if err != nil {
				t.Fatal(err)
			}
			if answer.Left != revMem || answer.LeftRemaining != 1 {
				t.Errorf("the API's answer for a stop whose image cannot be used: %+v", answer)
			}
			bulk, err := svc.RekeyBulk(r.ctx, run.RekeyBulkRequest{KIDs: []string{k1.KID}})
			if err != nil || bulk.Unusable != 1 {
				t.Errorf("the API's answer for a bulk pass: %+v, %v", bulk, err)
			}
			return &answer
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newKeyRig(t)
			k1, err := r.src.Mint("acme", revRun)
			if err != nil {
				t.Fatal(err)
			}
			defer k1.Zero()
			svc := NewService(r.store, newPool(), Config{Daemon: "host-a"}, quiet())
			if answer := act(t, r, svc, k1); answer.Status != string(RekeyPending) {
				t.Errorf("the API's answer: %s, want pending", answer.Status)
			}
		})
	}
}
