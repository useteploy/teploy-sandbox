package offhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/s3"
)

func newCustodyMemoryStore(t *testing.T, objs Objects) (*Store, *Keyring, *LocalKeySource) {
	t.Helper()
	fmk := testKeyring(t, 1)
	root := make([]byte, KeySize)
	for i := range root {
		root[i] = byte(0x30 + i)
	}
	src, err := NewLocalKeySource(root)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(objs, "fleet", fmk, slog.New(slog.NewTextHandler(io.Discard, nil)))
	store.ChunkBytes = 4096
	store.Parallel = 2
	store.conditional = true
	store.conditionalPutMatch = true
	store.conditionalDeleteMatch = true
	store.SetKeySource(src)
	return store, fmk, src
}

func TestMemorySnapshotPurposeInvariants(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, _, src := newCustodyMemoryStore(t, objs)

	const (
		runID  = "01JMEM00000000000000000001"
		diskID = "01jmemdsk00000000000000001"
		memID  = "01jmemmmy00000000000000001"
	)
	hold, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Zero()

	// PurposeMemory under base- ID must be refused.
	if _, err := store.UploadV2(ctx, Manifest{
		ID: BaseID("12345"), Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID,
	}, &hold, strings.NewReader("mem")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("PurposeMemory with base- ID: got %v, want ErrCorrupt", err)
	}
	// PurposeMemory without hold key (FMK only) must be refused.
	if _, err := store.UploadV2(ctx, Manifest{
		ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID,
	}, nil, strings.NewReader("mem")); !errors.Is(err, errNoHoldKeyGiven) {
		t.Fatalf("PurposeMemory with nil hold: got %v, want errNoHoldKeyGiven", err)
	}
	// PurposeMemory without DiskSnapshot must be refused.
	if _, err := store.UploadV2(ctx, Manifest{
		ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme",
	}, &hold, strings.NewReader("mem")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("PurposeMemory without DiskSnapshot: got %v, want ErrCorrupt", err)
	}
	// PurposeMemory with Parent must be refused.
	if _, err := store.UploadV2(ctx, Manifest{
		ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID, Parent: diskID,
		ParentStreamSHA256: strings.Repeat("a", 64),
	}, &hold, strings.NewReader("mem")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("PurposeMemory with Parent: got %v, want ErrCorrupt", err)
	}
	// PurposeStop with DiskSnapshot must be refused.
	if _, err := store.UploadV2(ctx, Manifest{
		ID: diskID, Purpose: PurposeStop, Run: runID, Tenant: "acme", DiskSnapshot: diskID,
	}, &hold, strings.NewReader("disk")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("PurposeStop with DiskSnapshot: got %v, want ErrCorrupt", err)
	}

	// Valid upload succeeds, stores DiskSnapshot in public section, and is
	// refused by DeleteSnapshot / excluded from ListSnapshots.
	if _, err := store.UploadV2(ctx, Manifest{
		ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID, GUID: "777",
	}, &hold, strings.NewReader("memory-payload-bytes")); err != nil {
		t.Fatalf("valid PurposeMemory upload: %v", err)
	}
	got, _, err := store.Manifest(ctx, memID)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	if got.Purpose != PurposeMemory || got.DiskSnapshot != diskID || got.Tenant != "acme" || got.KID != hold.KID {
		t.Fatalf("unexpected manifest fields: %+v", got)
	}
	snaps := newPool()
	svc := NewService(store, snaps, Config{Daemon: "host-a"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := svc.DeleteSnapshot(ctx, snaps.Ref(memID)); !errors.Is(err, run.ErrNotCallerSnapshot) {
		t.Fatalf("DeleteSnapshot on memory image: got %v, want ErrNotCallerSnapshot", err)
	}
	listed, err := svc.ListSnapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range listed {
		if s.ID == memID {
			t.Fatalf("ListSnapshots exposed PurposeMemory snapshot %s", memID)
		}
	}
}

func TestMemorySnapshotGCPairingAndSameRoundCondemnation(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, _, src := newCustodyMemoryStore(t, objs)

	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return clock }
	objs.Now = func() time.Time { return clock }
	grace := time.Hour

	const (
		runID   = "01JGC000000000000000000001"
		disk1ID = "01jgcdsk000000000000000001"
		mem1ID  = "01jgcmem000000000000000001"
		disk2ID = "01jgcdsk000000000000000002"
	)
	hold, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Zero()

	if _, err := store.UploadV2(ctx, Manifest{
		ID: disk1ID, Purpose: PurposeStop, Run: runID, Tenant: "acme", GUID: "101",
	}, &hold, strings.NewReader("disk-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UploadV2(ctx, Manifest{
		ID: mem1ID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: disk1ID, GUID: "101",
	}, &hold, strings.NewReader("mem-1")); err != nil {
		t.Fatal(err)
	}
	if err := store.AdvanceV2(ctx, Record{
		Run: runID, Generation: 1, State: RecordStopped, Tenant: "acme",
		Snapshot: disk1ID, MemorySnapshot: mem1ID, Payload: json.RawMessage(`{"id":"` + runID + `"}`),
	}, &hold, "host-a", false); err != nil {
		t.Fatal(err)
	}

	// While gen 1 names (disk1, mem1), Collect keeps BOTH even well past grace.
	if _, err := store.Collect(ctx, grace); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * grace)
	if _, err := store.Collect(ctx, grace); err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.HasSnapshot(ctx, mem1ID); !ok {
		t.Fatal("active PurposeMemory was collected while newest record still named it")
	}

	// Case A: record moves on to disk2 (incremental on disk1) with NO memory image.
	// disk1 stays kept as disk2's parent, while mem1 is no longer named by the newest
	// record and MUST be collected after grace!
	d1Manifest, _, err := store.Manifest(ctx, disk1ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d1Manifest.openSealed(hold); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UploadV2(ctx, Manifest{
		ID: disk2ID, Purpose: PurposeStop, Run: runID, Tenant: "acme",
		Parent: disk1ID, GUID: "102", ParentGUID: "101", Depth: 1, ParentStreamSHA256: d1Manifest.StreamSHA256,
	}, &hold, strings.NewReader("disk-2")); err != nil {
		t.Fatal(err)
	}
	if err := store.AdvanceV2(ctx, Record{
		Run: runID, Generation: 2, State: RecordStopped, Tenant: "acme",
		Snapshot: disk2ID, Payload: json.RawMessage(`{"id":"` + runID + `"}`),
	}, &hold, "host-a", false); err != nil {
		t.Fatal(err)
	}
	// First observation marks mem1 unreferenced; after grace, mem1 goes while disk1 & disk2 stay.
	if _, err := store.Collect(ctx, grace); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * grace)
	if _, err := store.Collect(ctx, grace); err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.HasSnapshot(ctx, mem1ID); ok {
		t.Fatal("unreferenced PurposeMemory was not collected even though newest record dropped it")
	}
	if ok, _ := store.HasSnapshot(ctx, disk1ID); !ok {
		t.Fatal("disk1 parent was wrongly collected while disk2 builds on it")
	}

	// Case B (same-round paired condemnation): destroy the run so disk2 becomes
	// unreferenced, observe it at t0, upload an orphan mem2 paired with disk2 at
	// t0 + 30m (not independently grace-aged yet), then at t0 + 61m Collect
	// condemns disk2 AND MUST condemn mem2 in the SAME round!
	if err := store.AdvanceV2(ctx, Record{
		Run: runID, Generation: 3, State: RecordDestroyed, Tenant: "acme",
	}, nil, "host-a", false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Collect(ctx, grace); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(30 * time.Minute)
	const mem2ID = "01jgcmem000000000000000002"
	if _, err := store.UploadV2(ctx, Manifest{
		ID: mem2ID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: disk2ID, GUID: "102",
	}, &hold, strings.NewReader("mem-2")); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(35 * time.Minute) // disk2 is 65m old (> grace), mem2 is only 35m old (< grace)
	if _, err := store.Collect(ctx, grace); err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.HasSnapshot(ctx, disk2ID); ok {
		t.Fatal("disk2 should have been condemned and deleted")
	}
	if ok, _ := store.HasSnapshot(ctx, mem2ID); ok {
		t.Fatal("paired PurposeMemory mem2 was NOT condemned in the same round as disk2")
	}
}

// Key custody adversarial test #1 extended to PurposeMemory:
// FMK + full bucket access without the tenant's hold key cannot decrypt any
// memory chunk or forge a PurposeMemory manifest that DownloadMemory accepts.
func TestMemoryCustodyAdversarial1_FMKOnlyNoHoldKey(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, fmk, src := newCustodyMemoryStore(t, objs)

	const (
		runID  = "01JADV10000000000000000001"
		diskID = "01jadv1dsk0000000000000001"
		memID  = "01jadv1mem0000000000000001"
	)
	hold, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Zero()

	secretPayload := "TOP-SECRET-GUEST-TLS-PRIVATE-KEY-MATERIAL"
	uploaded, err := store.UploadV2(ctx, Manifest{
		ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID, GUID: "1",
	}, &hold, strings.NewReader(secretPayload))
	if err != nil {
		t.Fatal(err)
	}

	// Verify no object in the bucket leaks plaintext and FMK-only host gets ErrNeedKey.
	var foundChunk bool
	if err := objs.Walk(ctx, "", func(o s3.Object) error {
		raw, err := objs.Get(ctx, o.Key, 1<<20)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, []byte(secretPayload)) {
			t.Fatalf("plaintext memory leaked in object %s", o.Key)
		}
		if strings.HasSuffix(o.Key, "/00000000") {
			foundChunk = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !foundChunk {
		t.Fatal("expected at least one encrypted memory chunk")
	}

	// Host with FMK + bucket access, empty PushedKeySource (no hold key).
	attackerStore := NewStore(objs, "fleet", fmk, slog.New(slog.NewTextHandler(io.Discard, nil)))
	attackerStore.SetKeySource(NewPushedKeySource())
	attackerStore.SetPushed(true)
	attackerSvc := NewService(attackerStore, newPool(), Config{Daemon: "attacker"}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	var dst bytes.Buffer
	if err := attackerSvc.DownloadMemory(ctx, run.DownloadMemoryRequest{
		ID: memID, Run: runID, DiskID: diskID, Tenant: "acme", ExpectKID: hold.KID, ExpectStreamSHA256: uploaded.StreamSHA256,
	}, &dst); !errors.Is(err, run.ErrRemoteNeedKey) {
		t.Fatalf("FMK-only DownloadMemory: got %v, want ErrRemoteNeedKey", err)
	}
	if dst.Len() != 0 {
		t.Fatalf("FMK-only host received %d bytes", dst.Len())
	}

	// Attacker with FMK tries to forge a v1 memory manifest for a custody host:
	// DownloadMemory must refuse it.
	const forgedID = "01jadv1frged00000000000001"
	v1Key, err := fmk.NewKey(runID)
	if err != nil {
		t.Fatal(err)
	}
	v1Store := NewStore(objs, "fleet", fmk, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := v1Store.Upload(ctx, Manifest{
		ID: forgedID, Purpose: PurposeMemory, Run: runID, DiskSnapshot: diskID, GUID: "1",
	}, v1Key, strings.NewReader("forged-memory")); err != nil {
		t.Fatal(err)
	}
	victimSvc := NewService(store, newPool(), Config{Daemon: "victim"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := victimSvc.DownloadMemory(ctx, run.DownloadMemoryRequest{
		ID: forgedID, Run: runID, DiskID: diskID, Tenant: "acme",
	}, &dst); !errors.Is(err, ErrV1Refused) {
		t.Fatalf("forged v1 memory manifest: got %v, want ErrV1Refused", err)
	}
}

// Key custody adversarial test #2 extended to PurposeMemory:
// Tenant A's memory chunks & manifest copied under Tenant B's names with the
// public section re-sealed under FMK to claim Tenant B: DownloadMemory fails.
func TestMemoryCustodyAdversarial2_CrossTenantSwapRefused(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, fmk, src := newCustodyMemoryStore(t, objs)

	const (
		runA  = "01JADV2A000000000000000001"
		diskA = "01jadv2dsk0a00000000000001"
		memA  = "01jadv2mema000000000000001"
		runB  = "01JADV2B000000000000000002"
		diskB = "01jadv2dsk0b00000000000002"
		memB  = "01jadv2memb000000000000002"
	)
	holdA, err := src.Mint("tenant-a", runA)
	if err != nil {
		t.Fatal(err)
	}
	defer holdA.Zero()
	holdB, err := src.Mint("tenant-b", runB)
	if err != nil {
		t.Fatal(err)
	}
	defer holdB.Zero()

	upA, err := store.UploadV2(ctx, Manifest{
		ID: memA, Purpose: PurposeMemory, Run: runA, Tenant: "tenant-a", DiskSnapshot: diskA, GUID: "1",
	}, &holdA, strings.NewReader("tenant-a-memory-secret"))
	if err != nil {
		t.Fatal(err)
	}

	// Copy tenant A's chunk into tenant B's memB path and rewrite the public
	// section under FMK to claim tenant-b / runB / diskB while keeping A's sealed section.
	rawChunk, err := objs.Get(ctx, store.chunkKey(memA, upA.Attempt, 0), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := objs.Put(ctx, store.chunkKey(memB, upA.Attempt, 0), rawChunk, s3.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	rawManifestA, err := objs.Get(ctx, store.manifestKey(memA), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var env EnvelopeV2
	if err := json.Unmarshal(rawManifestA, &env); err != nil {
		t.Fatal(err)
	}
	forgedPub := ManifestPublicV2{
		Version: EnvelopeVersionV2, ID: memB, Purpose: PurposeMemory,
		Tenant: "tenant-b", Run: runB, KID: holdB.KID, CreatedAt: upA.CreatedAt,
		DiskSnapshot: diskB, GUID: "1", Attempt: upA.Attempt, ChunkBytes: upA.ChunkBytes,
		Chunks: upA.Chunks, StreamBytes: upA.StreamBytes, StoredBytes: upA.StoredBytes,
	}
	pubBytes, _ := json.Marshal(forgedPub)
	pubAEAD, err := fmk.PublicAEAD(fmk.id, kindManifest, memB)
	if err != nil {
		t.Fatal(err)
	}
	sealedPub, err := sealSection(pubAEAD, pubBytes, publicAADV2(kindManifest, memB))
	if err != nil {
		t.Fatal(err)
	}
	env.PublicNonce, env.Public = sealedPub[:pubAEAD.NonceSize()], sealedPub[pubAEAD.NonceSize():]
	env.Key = holdB.Wrapped
	forgedRaw, _ := json.Marshal(env)
	if err := objs.Put(ctx, store.manifestKey(memB), forgedRaw, s3.PutOptions{}); err != nil {
		t.Fatal(err)
	}

	svc := NewService(store, newPool(), Config{Daemon: "host-b"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var dst bytes.Buffer
	if err := svc.DownloadMemory(ctx, run.DownloadMemoryRequest{
		ID: memB, Run: runB, DiskID: diskB, Tenant: "tenant-b", ExpectKID: holdB.KID,
	}, &dst); err == nil {
		t.Fatal("cross-tenant swapped PurposeMemory manifest unexpectedly succeeded")
	}
	if dst.Len() != 0 {
		t.Fatalf("cross-tenant download leaked %d bytes", dst.Len())
	}
}

// Key custody adversarial test #6 extended to PurposeMemory:
// A memory snapshot sealed under a superseded hold key K1 is refused when the
// resuming host expects K2 (even though K1 belongs to the same tenant & run).
func TestMemoryCustodyAdversarial6_SupersededHoldKeyRefused(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, _, src := newCustodyMemoryStore(t, objs)

	const (
		runID  = "01JADV60000000000000000001"
		diskID = "01jadv6dsk0000000000000001"
		memID  = "01jadv6mem0000000000000001"
	)
	k1, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	k2, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Zero()

	up, err := store.UploadV2(ctx, Manifest{
		ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID, GUID: "1",
	}, &k1, strings.NewReader("old-key-memory"))
	if err != nil {
		t.Fatal(err)
	}

	svc := NewService(store, newPool(), Config{Daemon: "host-b"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var dst bytes.Buffer
	if err := svc.DownloadMemory(ctx, run.DownloadMemoryRequest{
		ID: memID, Run: runID, DiskID: diskID, Tenant: "acme",
		ExpectKID: k2.KID, ExpectStreamSHA256: up.StreamSHA256,
	}, &dst); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("superseded hold key K1 accepted when K2 expected: got %v, want ErrCorrupt", err)
	}
}

// Key custody adversarial test #14 extended to PurposeMemory:
// After RekeyBulk + one Collect, NOTHING in the bucket (disk snapshot, paired
// memory snapshot, or stopped record) opens with the old hold key K1, while
// the memory snapshot still downloads intact under K2 with MemorySnapshot preserved.
func TestMemoryCustodyAdversarial14_RekeyAndCollectLeavesNothingUnderOldKey(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, fmk, src := newCustodyMemoryStore(t, objs)
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return clock }
	objs.Now = func() time.Time { return clock }

	const (
		runID  = "01JADV14000000000000000001"
		diskID = "01jadv14dsk000000000000001"
		memID  = "01jadv14mem000000000000001"
	)
	k1, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	k2, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Zero()

	memPayload := "guest-memory-contents-surviving-rekey"
	if _, err := store.UploadV2(ctx, Manifest{
		ID: diskID, Purpose: PurposeStop, Run: runID, Tenant: "acme", GUID: "42",
	}, &k1, strings.NewReader("disk-contents")); err != nil {
		t.Fatal(err)
	}
	upMem, err := store.UploadV2(ctx, Manifest{
		ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID, GUID: "42",
	}, &k1, strings.NewReader(memPayload))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AdvanceV2(ctx, Record{
		Run: runID, Generation: 1, State: RecordStopped, Tenant: "acme",
		Snapshot: diskID, MemorySnapshot: memID, Payload: json.RawMessage(`{"id":"` + runID + `"}`),
	}, &k1, "host-a", false); err != nil {
		t.Fatal(err)
	}

	// Re-key everything under K1 -> K2 (disk, memory, and stopped record).
	stats, err := store.RekeyBulk(ctx, RekeyBulkOptions{
		KIDs:    []string{k1.KID},
		NewKeys: map[string]HoldKey{runID: k2},
		Grace:   time.Hour,
	})
	if err != nil {
		t.Fatalf("RekeyBulk: %v", err)
	}
	// The stop's own pass moves its memory image, so the image's turn in
	// the bulk pass finds it done already.
	if stats.Rekeyed != 1 || stats.Already != 1 || stats.OldKeysRemaining != 0 {
		t.Fatalf("RekeyBulk stats = %+v, want Rekeyed=1 Already=1 OldKeysRemaining=0", stats)
	}

	// Run Collect after grace so any aged markers/old attempts are gone.
	if _, err := store.Collect(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * time.Hour)
	if _, err := store.Collect(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}

	// Verify record still carries MemorySnapshot under K2 and memory downloads cleanly.
	rec, _, err := store.Latest(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.KID != k2.KID || rec.MemorySnapshot != memID {
		t.Fatalf("record after rekey: kid=%s mem=%s, want kid=%s mem=%s", rec.KID, rec.MemorySnapshot, k2.KID, memID)
	}
	svc := NewService(store, newPool(), Config{Daemon: "host-a"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var got bytes.Buffer
	if err := svc.DownloadMemory(ctx, run.DownloadMemoryRequest{
		ID: memID, Run: runID, DiskID: diskID, Tenant: "acme",
		ExpectKID: k2.KID, ExpectStreamSHA256: upMem.StreamSHA256,
	}, &got); err != nil {
		t.Fatalf("DownloadMemory under K2 after rekey: %v", err)
	}
	if got.String() != memPayload {
		t.Fatalf("memory payload after rekey = %q, want %q", got.String(), memPayload)
	}

	// Verify NOTHING in the bucket opens with K1 (manifests, records, or chunks).
	if err := objs.Walk(ctx, "", func(o s3.Object) error {
		raw, err := objs.Get(ctx, o.Key, 1<<20)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), k1.KID) {
			t.Fatalf("object %s still references old hold key %s", o.Key, k1.KID)
		}
		if strings.HasSuffix(o.Key, "/manifest") {
			id := strings.Split(strings.TrimPrefix(o.Key, "fleet/v1/snap/"), "/")[0]
			opened, err := OpenPublicV2(fmk, kindManifest, id, raw)
			if err != nil {
				return err
			}
			if _, err := OpenSealedV2(kindManifest, id, opened, k1); err == nil {
				t.Fatalf("manifest %s still opens with old hold key K1", id)
			}
		}
		if strings.Contains(o.Key, "/run/") {
			id, gen, ok := store.parseRecordKey(o.Key)
			if ok {
				opened, err := OpenPublicV2(fmk, kindRecord, recordName(id, gen), raw)
				if err != nil {
					return err
				}
				if _, err := OpenSealedV2(kindRecord, recordName(id, gen), opened, k1); err == nil {
					t.Fatalf("record %s/%d still opens with old hold key K1", id, gen)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Also verify FMK rotation preserves Record.MemorySnapshot and Manifest.DiskSnapshot.
	// The fleet's next key, which still opens what the current one wrapped
	// (newCustodyMemoryStore's keyring is filled with 1s).
	nextFMK, err := NewKeyring(bytes.Repeat([]byte{0x99}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	defer nextFMK.Close()
	if err := nextFMK.AddPrevious(bytes.Repeat([]byte{1}, KeySize)); err != nil {
		t.Fatal(err)
	}
	rotStore := NewStore(objs, "fleet", nextFMK, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rotStore.conditional = true
	rotStore.conditionalPutMatch = true
	rotStore.conditionalDeleteMatch = true
	rotStore.SetKeySource(src)
	if _, err := rotStore.Rotate(ctx, "host-a", false); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	afterRotRec, _, err := rotStore.Latest(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if afterRotRec.MemorySnapshot != memID {
		t.Fatalf("FMK rotation dropped MemorySnapshot: got %q, want %q", afterRotRec.MemorySnapshot, memID)
	}
	afterRotMan, _, err := rotStore.Manifest(ctx, memID)
	if err != nil {
		t.Fatal(err)
	}
	if afterRotMan.DiskSnapshot != diskID {
		t.Fatalf("FMK rotation dropped DiskSnapshot: got %q, want %q", afterRotMan.DiskSnapshot, diskID)
	}
}

// A memory image is downloaded only as the stream its record pinned
// (ExpectStreamSHA256): one under another stream's hash is refused before
// a byte is written, in key custody and in the legacy format alike.
func TestMemoryDownloadIsHeldToThePinnedStreamHash(t *testing.T) {
	ctx := context.Background()
	const (
		runID  = "01JPN000000000000000000001"
		diskID = "01jpndsk000000000000000001"
		memID  = "01jpnmem000000000000000001"
	)
	payload := "pinned-memory-stream"
	for name, custody := range map[string]bool{"key custody": true, "legacy": false} {
		t.Run(name, func(t *testing.T) {
			objs := offhosttest.NewMemory()
			var (
				store *Store
				sent  string
			)
			if custody {
				made, _, src := newCustodyMemoryStore(t, objs)
				store = made
				hold, err := src.Mint("acme", runID)
				if err != nil {
					t.Fatal(err)
				}
				defer hold.Zero()
				uploaded, err := store.UploadV2(ctx, Manifest{ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID, GUID: "7"}, &hold, strings.NewReader(payload))
				if err != nil {
					t.Fatal(err)
				}
				sent = uploaded.StreamSHA256
			} else {
				store = NewStore(objs, "fleet", testKeyring(t, 1), quiet())
				store.ChunkBytes = 4096
				key, err := store.Keys().NewKey(runID)
				if err != nil {
					t.Fatal(err)
				}
				uploaded, err := store.Upload(ctx, Manifest{ID: memID, Purpose: PurposeMemory, Run: runID, DiskSnapshot: diskID, GUID: "7"}, key, strings.NewReader(payload))
				if err != nil {
					t.Fatal(err)
				}
				sent = uploaded.StreamSHA256
			}
			svc := NewService(store, newPool(), Config{Daemon: "host-b"}, quiet())
			request := run.DownloadMemoryRequest{ID: memID, Run: runID, DiskID: diskID, Tenant: "acme", ExpectStreamSHA256: strings.Repeat("ab", 32)}
			if request.ExpectStreamSHA256 == sent {
				t.Fatal("the pin is the stream's hash by coincidence")
			}
			var dst bytes.Buffer
			if err := svc.DownloadMemory(ctx, request, &dst); !errors.Is(err, ErrCorrupt) || dst.Len() != 0 {
				t.Fatalf("another stream's hash: %v, %d bytes written; want ErrCorrupt and none", err, dst.Len())
			}
			request.ExpectStreamSHA256 = sent
			if err := svc.DownloadMemory(ctx, request, &dst); err != nil || dst.String() != payload {
				t.Fatalf("the pinned stream: %v, %q", err, dst.String())
			}
		})
	}
}

// DownloadMemory refuses an image that is not the run's, not the
// tenant's, or not the one paired with the disk snapshot asked for,
// before a byte is written. The host here holds both tenants' keys, so
// only the checks stand between a tenant and another's memory.
func TestMemoryDownloadRefusesWhatItWasNotAskedFor(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, _, src := newCustodyMemoryStore(t, objs)
	const (
		runA  = "01JASK00000000000000000001"
		runB  = "01JASK00000000000000000002"
		disk1 = "01jaskdsk00000000000000001"
		disk2 = "01jaskdsk00000000000000002"
		memA  = "01jaskmem00000000000000001"
	)
	holdA, err := src.Mint("tenant-a", runA)
	if err != nil {
		t.Fatal(err)
	}
	defer holdA.Zero()
	holdB, err := src.Mint("tenant-b", runB)
	if err != nil {
		t.Fatal(err)
	}
	defer holdB.Zero()
	payload := "tenant-a-s-memory"
	if _, err := store.UploadV2(ctx, Manifest{ID: memA, Purpose: PurposeMemory, Run: runA, Tenant: "tenant-a", DiskSnapshot: disk1, GUID: "9"}, &holdA, strings.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	svc := NewService(store, newPool(), Config{Daemon: "host-b"}, quiet())
	right := run.DownloadMemoryRequest{ID: memA, Run: runA, DiskID: disk1, Tenant: "tenant-a"}
	for name, wrong := range map[string]func(*run.DownloadMemoryRequest){
		"asked for as another run's":           func(r *run.DownloadMemoryRequest) { r.Run = runB },
		"asked for as another tenant's":        func(r *run.DownloadMemoryRequest) { r.Tenant = "tenant-b" },
		"asked for with another disk snapshot": func(r *run.DownloadMemoryRequest) { r.DiskID = disk2 },
	} {
		request := right
		wrong(&request)
		var dst bytes.Buffer
		if err := svc.DownloadMemory(ctx, request, &dst); !errors.Is(err, ErrCorrupt) || dst.Len() != 0 {
			t.Errorf("%s: %v, %d bytes written; want ErrCorrupt and none", name, err, dst.Len())
		}
	}
	var dst bytes.Buffer
	if err := svc.DownloadMemory(ctx, right, &dst); err != nil || dst.String() != payload {
		t.Fatalf("asked for as what it is: %v, %q", err, dst.String())
	}
}
