package offhost

// Tests of the review of the memory images' key custody (the G3 pass on
// PR #30). Each is a reproduction the reviewer wrote, kept as evidence
// in the repository's own words: each failed before its fix, or fails
// without the check it is named for.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/s3"
)

// memoryStop uploads a stop as a daemon does: the disk snapshot, the
// memory image paired with it, and the stopped record naming both, all
// under hold.
func memoryStop(t *testing.T, store *Store, hold *HoldKey, runID, diskID, memID, memory string) *Manifest {
	t.Helper()
	ctx := context.Background()
	if _, err := store.UploadV2(ctx, Manifest{ID: diskID, Purpose: PurposeStop, Run: runID, Tenant: hold.Tenant, GUID: "42"}, hold, strings.NewReader("disk-contents")); err != nil {
		t.Fatal(err)
	}
	uploaded, err := store.UploadV2(ctx, Manifest{ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: hold.Tenant, DiskSnapshot: diskID, GUID: "42"}, hold, strings.NewReader(memory))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AdvanceV2(ctx, Record{
		Run: runID, Generation: 1, State: RecordStopped, Tenant: hold.Tenant,
		Snapshot: diskID, MemorySnapshot: memID, Payload: json.RawMessage(`{"id":"` + runID + `"}`),
	}, hold, "host-a", false); err != nil {
		t.Fatal(err)
	}
	return uploaded
}

// The memory image and the disk snapshot of one stop are one unit in a
// re-key. Re-keying the stop snapshot by itself used to move the record
// to the new key, delete the record's earlier generations, and answer
// that nothing remained under the old key, while the memory image that
// very record named still decrypted whole for a holder of the old key.
// (The bulk route, by key ID, visits both objects, which is why the
// adversarial test 14 did not see it.)
func TestRekeyingAStopMovesItsMemoryImageWithIt(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, _, src := newCustodyMemoryStore(t, objs)
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return clock }
	objs.Now = func() time.Time { return clock }
	const (
		runID  = "01JRVB10000000000000000001"
		diskID = "01jrvb1dsk0000000000000001"
		memID  = "01jrvb1mem0000000000000001"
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
	memory := "guest-memory-with-a-tls-key-in-it"
	memoryStop(t, store, &k1, runID, diskID, memID, memory)

	res, err := store.RekeySnapshot(ctx, RekeySnapshotRequest{ID: diskID, NewHold: &k2, Grace: time.Hour})
	if err != nil {
		t.Fatalf("re-key of the stop snapshot: %v", err)
	}
	if res.Status != RekeyDone || res.OldKeysRemaining != 0 {
		t.Fatalf("the re-key answered %+v", res)
	}
	image, _, err := store.Manifest(ctx, memID)
	if err != nil {
		t.Fatal(err)
	}
	if image.KID != k2.KID {
		t.Fatalf("the memory image is still under %s; the record moved to %s", image.KID, k2.KID)
	}
	var got bytes.Buffer
	if err := store.DownloadV2(ctx, image, k1, &got); err == nil {
		t.Fatal("the memory image still opens under the old hold key")
	}
	got.Reset()
	if err := store.DownloadV2(ctx, image, k2, &got); err != nil || got.String() != memory {
		t.Fatalf("the memory image under the new key: %v, %q", err, got.String())
	}
	record, _, err := store.Latest(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if record.KID != k2.KID || record.Snapshot != diskID || record.MemorySnapshot != memID {
		t.Fatalf("the record after the re-key: kid %s, disk %q, memory %q", record.KID, record.Snapshot, record.MemorySnapshot)
	}
	// After a collection nothing of the stop names the old key.
	for range 2 {
		clock = clock.Add(2 * time.Hour)
		if _, err := store.Collect(ctx, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if err := objs.Walk(ctx, "", func(o s3.Object) error {
		raw, err := objs.Get(ctx, o.Key, 1<<20)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, []byte(k1.KID)) {
			t.Fatalf("object %s still names the old hold key %s", o.Key, k1.KID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A stop already under the new key, with its memory image still under the
// old one (a pass cut short after the disk snapshot moved), is finished
// by a retried re-key of the stop: the image moves, and the record with
// it.
func TestARetriedRekeyOfAStopFinishesMovingItsMemoryImage(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, _, src := newCustodyMemoryStore(t, objs)
	const (
		runID  = "01JRVB60000000000000000001"
		diskID = "01jrvb6dsk0000000000000001"
		memID  = "01jrvb6mem0000000000000001"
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
	memoryStop(t, store, &k1, runID, diskID, memID, "memory-of-a-cut-short-pass")

	// The pass is cut short once the disk snapshot has moved and before
	// its record is written.
	cut := errors.New("cut short after the disk snapshot moved")
	if _, err := store.RekeySnapshot(ctx, RekeySnapshotRequest{ID: diskID, NewHold: &k2, Grace: time.Hour, StepHook: func(step int) error {
		if step == 7 {
			return cut
		}
		return nil
	}}); !errors.Is(err, cut) {
		t.Fatalf("the cut-short pass: %v", err)
	}
	kid := func(id string) string {
		manifest, _, err := store.Manifest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return manifest.KID
	}
	record, _, err := store.Latest(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if kid(diskID) != k2.KID || kid(memID) != k1.KID || record.KID != k1.KID {
		t.Fatalf("after the cut-short pass: disk %s, memory %s, record %s", kid(diskID), kid(memID), record.KID)
	}

	// Retried: the stop is under the new key already; its image and the
	// record are moved now.
	res, err := store.RekeySnapshot(ctx, RekeySnapshotRequest{ID: diskID, NewHold: &k2, Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != RekeyAlready || res.OldKeysRemaining != 0 {
		t.Fatalf("the retried re-key answered %+v", res)
	}
	record, _, err = store.Latest(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if image := kid(memID); image != k2.KID || record.KID != k2.KID || record.MemorySnapshot != memID {
		t.Fatalf("after the retry: memory %s, record %s naming memory %q", image, record.KID, record.MemorySnapshot)
	}
}

// In local key custody a bulk re-key mints its own keys: one per run, so
// a stop's disk snapshot, its memory image and the record naming both end
// under one key. Minted per object, the record followed whichever was
// visited last, and a resume, expecting the record's key for the image,
// was refused it: kept, named and never restored.
func TestABulkRekeyInLocalModeKeepsAStopsDiskMemoryAndRecordUnderOneKey(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, _, src := newCustodyMemoryStore(t, objs)
	const (
		runID = "01JRVB20000000000000000001"
		// The image sorts before the disk snapshot, as it does whenever the
		// disk snapshot is incremental.
		memID  = "01jrvb20mem000000000000001"
		diskID = "01jrvb21dsk000000000000001"
	)
	k1, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memory := "memory-that-should-survive-a-re-key"
	uploaded := memoryStop(t, store, &k1, runID, diskID, memID, memory)

	stats, err := store.RekeyBulk(ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil {
		t.Fatalf("RekeyBulk: %v", err)
	}
	if stats.Rekeyed != 2 || stats.OldKeysRemaining != 0 {
		t.Fatalf("RekeyBulk: %+v", stats)
	}
	kid := func(id string) string {
		manifest, _, err := store.Manifest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return manifest.KID
	}
	record, _, err := store.Latest(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if record.KID == k1.KID || record.KID != kid(diskID) || record.KID != kid(memID) {
		t.Fatalf("after the pass: record %s, disk %s, memory %s; was %s", record.KID, kid(diskID), kid(memID), k1.KID)
	}
	// A resume, led by the record's key, gets the image.
	svc := NewService(store, newPool(), Config{Daemon: "host-a"}, quiet())
	var got bytes.Buffer
	if err := svc.DownloadMemory(ctx, run.DownloadMemoryRequest{
		ID: memID, Run: runID, DiskID: diskID, Tenant: "acme",
		ExpectKID: record.KID, ExpectStreamSHA256: uploaded.StreamSHA256,
	}, &got); err != nil || got.String() != memory {
		t.Fatalf("the image the re-keyed record names, to the resume that record leads: %v, %q", err, got.String())
	}
}

// A run still marked legacy is the one case where the store itself reads
// a v1 envelope in key custody mode. There the download's own refusal is
// what stands between a fleet-key holder and a forged v1 memory image.
func TestAV1MemoryImageOfALegacyRunIsRefusedByTheDownload(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, fmk, _ := newCustodyMemoryStore(t, objs)
	const (
		runID  = "01JRVB30000000000000000001"
		diskID = "01jrvb3dsk0000000000000001"
		memID  = "01jrvb3mem0000000000000001"
	)
	store.SetLegacyRuns(map[string]bool{runID: true})
	store.SetLegacyRead(true)
	v1Key, err := fmk.NewKey(runID)
	if err != nil {
		t.Fatal(err)
	}
	v1Store := NewStore(objs, "fleet", fmk, quiet())
	v1Store.ChunkBytes = 4096
	forged, err := v1Store.Upload(ctx, Manifest{ID: memID, Purpose: PurposeMemory, Run: runID, DiskSnapshot: diskID, GUID: "1"}, v1Key, strings.NewReader("forged-with-the-fleet-key-alone"))
	if err != nil {
		t.Fatal(err)
	}
	if manifest, _, err := store.Manifest(ctx, memID); err != nil || manifest.v2 {
		t.Fatalf("the store was to read this v1 manifest as a legacy run's: %v", err)
	}
	svc := NewService(store, newPool(), Config{Daemon: "victim"}, quiet())
	for name, request := range map[string]run.DownloadMemoryRequest{
		"default tenant, legacy kid": {ID: memID, Run: runID, DiskID: diskID, ExpectKID: run.LegacyKID, ExpectStreamSHA256: forged.StreamSHA256},
		"no expectation at all":      {ID: memID, Run: runID, DiskID: diskID},
		"a tenant":                   {ID: memID, Run: runID, DiskID: diskID, Tenant: "acme", ExpectKID: run.LegacyKID},
	} {
		var dst bytes.Buffer
		err := svc.DownloadMemory(ctx, request, &dst)
		if !errors.Is(err, ErrV1Refused) || dst.Len() != 0 {
			t.Errorf("%s: a v1 memory image forged with the fleet key: %v, %d bytes; want ErrV1Refused and none", name, err, dst.Len())
		}
	}
}

// Another's memory image under this run's names is refused by the seal:
// no expected key and no pin are given, so nothing else could refuse it
// first. Across tenants, and across two runs of one tenant on a host
// that holds both keys. (Adversarial test 2 tries the first of these
// and accepts any error.)
func TestAnothersMemoryUnderThisRunsNamesIsRefusedByTheSeal(t *testing.T) {
	ctx := context.Background()
	for name, tenants := range map[string][2]string{
		"another tenant's":             {"tenant-a", "tenant-b"},
		"another run's of this tenant": {"tenant-a", "tenant-a"},
	} {
		t.Run(name, func(t *testing.T) {
			objs := offhosttest.NewMemory()
			store, fmk, src := newCustodyMemoryStore(t, objs)
			const (
				runA  = "01JRVB4A000000000000000001"
				diskA = "01jrvb4dska000000000000001"
				memA  = "01jrvb4mema000000000000001"
				runB  = "01JRVB4B000000000000000002"
				diskB = "01jrvb4dskb000000000000002"
				memB  = "01jrvb4memb000000000000002"
			)
			holdA, err := src.Mint(tenants[0], runA)
			if err != nil {
				t.Fatal(err)
			}
			defer holdA.Zero()
			holdB, err := src.Mint(tenants[1], runB)
			if err != nil {
				t.Fatal(err)
			}
			defer holdB.Zero()
			upA, err := store.UploadV2(ctx, Manifest{ID: memA, Purpose: PurposeMemory, Run: runA, Tenant: tenants[0], DiskSnapshot: diskA, GUID: "1"}, &holdA, strings.NewReader("a-s-memory"))
			if err != nil {
				t.Fatal(err)
			}
			// The first image's chunk under the second image's name.
			chunk, err := objs.Get(ctx, store.chunkKey(memA, upA.Attempt, 0), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			if err := objs.Put(ctx, store.chunkKey(memB, upA.Attempt, 0), chunk, s3.PutOptions{}); err != nil {
				t.Fatal(err)
			}
			raw, err := objs.Get(ctx, store.manifestKey(memA), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			svc := NewService(store, newPool(), Config{Daemon: "host-b"}, quiet())
			for forgery, edit := range map[string]func(*ManifestPublicV2, *EnvelopeV2){
				"A's key kept, public says B":     func(p *ManifestPublicV2, _ *EnvelopeV2) { p.KID = holdA.KID },
				"B's key named, A's key attached": func(p *ManifestPublicV2, _ *EnvelopeV2) { p.KID = holdB.KID },
				"B's key named and attached":      func(p *ManifestPublicV2, e *EnvelopeV2) { p.KID = holdB.KID; e.Key = holdB.Wrapped },
			} {
				var env EnvelopeV2
				if err := json.Unmarshal(raw, &env); err != nil {
					t.Fatal(err)
				}
				public := ManifestPublicV2{
					Version: EnvelopeVersionV2, ID: memB, Purpose: PurposeMemory,
					Tenant: tenants[1], Run: runB, CreatedAt: upA.CreatedAt,
					DiskSnapshot: diskB, GUID: "1", Attempt: upA.Attempt, ChunkBytes: upA.ChunkBytes,
					Chunks: upA.Chunks, StreamBytes: upA.StreamBytes, StoredBytes: upA.StoredBytes,
				}
				edit(&public, &env)
				publicBytes, err := json.Marshal(public)
				if err != nil {
					t.Fatal(err)
				}
				aead, err := fmk.PublicAEAD(fmk.id, kindManifest, memB)
				if err != nil {
					t.Fatal(err)
				}
				sealed, err := sealSection(aead, publicBytes, publicAADV2(kindManifest, memB))
				if err != nil {
					t.Fatal(err)
				}
				env.PublicNonce, env.Public = sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
				forged, err := json.Marshal(env)
				if err != nil {
					t.Fatal(err)
				}
				if err := objs.Put(ctx, store.manifestKey(memB), forged, s3.PutOptions{}); err != nil {
					t.Fatal(err)
				}
				var dst bytes.Buffer
				err = svc.DownloadMemory(ctx, run.DownloadMemoryRequest{ID: memB, Run: runB, DiskID: diskB, Tenant: tenants[1]}, &dst)
				if err == nil || dst.Len() != 0 {
					t.Errorf("%s: downloaded as the other run's (%d bytes): %v", forgery, dst.Len(), err)
					continue
				}
				if errors.Is(err, run.ErrBadRequest) {
					t.Errorf("%s: refused as a bad request, not by the seal: %v", forgery, err)
				}
			}
		})
	}
}

// A fleet-key holder who sees a memory upload's chunks arrive plants a
// manifest under the image's ID before the uploader writes its own. An
// uploader that finds a manifest already there takes it as its own only
// when its sealed section opens under a key this host holds: otherwise
// the stop's record would name the planted image.
func TestAPlantedMemoryManifestIsNotTakenAsTheUpload(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	store, fmk, src := newCustodyMemoryStore(t, objs)
	const (
		runID  = "01JRVB50000000000000000001"
		diskID = "01jrvb5dsk0000000000000001"
		memID  = "01jrvb5mem0000000000000001"
	)
	hold, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Zero()

	// The planter: the fleet key, the bucket, and a tenant key of their own making.
	attackerSrc, err := NewLocalKeySource(bytes.Repeat([]byte{0x77}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	attacker := NewStore(objs, "fleet", fmk, quiet())
	attacker.ChunkBytes = 4096
	attacker.SetKeySource(attackerSrc)
	forged, err := attackerSrc.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer forged.Zero()
	if _, err := attacker.UploadV2(ctx, Manifest{ID: memID, Purpose: PurposeMemory, Run: runID, Tenant: "acme", DiskSnapshot: diskID, GUID: "42"}, &forged, strings.NewReader("memory-of-the-planter-s-choosing")); err != nil {
		t.Fatalf("plant: %v", err)
	}

	svc := NewService(store, newPool(), Config{Daemon: "host-a"}, quiet())
	res, err := svc.UploadMemory(ctx, run.UploadMemoryRequest{ID: memID, Run: runID, DiskID: diskID, DiskGUID: "42", Tenant: "acme", Key: hold.Wrapped}, strings.NewReader("the-guest-s-real-memory"))
	if err == nil {
		t.Fatalf("the upload answered done (%+v) with a manifest planted under the image's name", res)
	}
	if errors.Is(err, run.ErrBadRequest) {
		t.Fatalf("refused as a bad request: %v", err)
	}
}

// The shape of a memory image in the formats themselves: a memory
// manifest names its run, its hold key and the snapshot ID it pairs with,
// and builds on nothing; only a memory manifest names a disk snapshot;
// and a record names a memory image by a snapshot ID, and never once the
// run is destroyed.
func TestTheFormatOfAMemoryImageAndItsRecord(t *testing.T) {
	const (
		runID  = "01JRVB70000000000000000001"
		diskID = "01jrvb7dsk0000000000000001"
		memID  = "01jrvb7mem0000000000000001"
		kid    = "0123456789abcdef0123456789abcdef"
	)
	manifest := func(id, purpose string, change func(*ManifestPublicV2)) error {
		m := ManifestPublicV2{
			Version: EnvelopeVersionV2, ID: id, Purpose: purpose, Tenant: "acme", Run: runID, KID: kid,
			DiskSnapshot: diskID, GUID: "42", Attempt: "abcdef0123456789", ChunkBytes: 4096,
			Chunks: []Chunk{{}}, StreamBytes: 10, StoredBytes: 30,
		}
		change(&m)
		return m.check(id)
	}
	if err := manifest(memID, PurposeMemory, func(*ManifestPublicV2) {}); err != nil {
		t.Fatalf("a memory manifest as this daemon writes one: %v", err)
	}
	for name, change := range map[string]func(*ManifestPublicV2){
		"names no run":                func(m *ManifestPublicV2) { m.Run = "" },
		"names no hold key":           func(m *ManifestPublicV2) { m.KID = "" },
		"builds on a parent":          func(m *ManifestPublicV2) { m.Parent, m.ParentGUID, m.Depth = diskID, "41", 1 },
		"pairs with no disk snapshot": func(m *ManifestPublicV2) { m.DiskSnapshot = "" },
		"pairs with a base image":     func(m *ManifestPublicV2) { m.DiskSnapshot = BaseID("12345") },
		"pairs with no snapshot ID":   func(m *ManifestPublicV2) { m.DiskSnapshot = "not-a-snapshot" },
	} {
		if err := manifest(memID, PurposeMemory, change); err == nil {
			t.Errorf("a memory manifest that %s: accepted", name)
		}
	}
	if err := manifest(BaseID("12345"), PurposeMemory, func(m *ManifestPublicV2) { m.ID = BaseID("12345") }); err == nil {
		t.Error("a memory manifest under a base image's ID: accepted")
	}
	// Only a memory manifest names a disk snapshot.
	for _, purpose := range []string{PurposeStop, PurposeSnapshot} {
		if err := manifest(diskID, purpose, func(m *ManifestPublicV2) {}); err == nil {
			t.Errorf("a %s manifest that names a disk snapshot: accepted", purpose)
		}
	}

	record := func(state string, change func(*RecordPublicV2)) error {
		r := RecordPublicV2{Version: EnvelopeVersionV2, Tenant: "acme", Run: runID, KID: kid, Generation: 1, State: state, Owner: "host-a", Write: "w", Snapshot: diskID}
		change(&r)
		return r.check(runID, 1)
	}
	if err := record(RecordStopped, func(r *RecordPublicV2) { r.MemorySnapshot = memID }); err != nil {
		t.Fatalf("a stopped record naming its memory image: %v", err)
	}
	for name, change := range map[string]func(*RecordPublicV2){
		"names no snapshot ID": func(r *RecordPublicV2) { r.MemorySnapshot = "not-a-snapshot" },
		"names a base image":   func(r *RecordPublicV2) { r.MemorySnapshot = BaseID("12345") },
	} {
		if err := record(RecordStopped, change); err == nil {
			t.Errorf("a record that %s as its memory image: accepted", name)
		}
	}
	if err := record(RecordDestroyed, func(r *RecordPublicV2) { r.KID, r.MemorySnapshot = "", memID }); err == nil {
		t.Error("a destroyed record that names a memory image: accepted")
	}
}

// A re-wrap (a tenant key's version moving on) carries the memory image
// a record names and the disk snapshot an image is paired with.
func TestARewrapCarriesAMemoryImage(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	root := randomBytes(t, KeySize)
	src, err := NewLocalKeySource(root)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(objs, "fleet", testKeyring(t, 1), quiet())
	store.ChunkBytes = 4096
	store.conditional = true
	store.conditionalPutMatch = true
	store.conditionalDeleteMatch = true
	store.SetKeySource(src)
	const (
		runID  = "01JRVB80000000000000000001"
		diskID = "01jrvb8dsk0000000000000001"
		memID  = "01jrvb8mem0000000000000001"
	)
	k1, err := src.Mint("acme", runID)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, store, &k1, runID, diskID, memID, "memory-through-a-rewrap")

	// The tenant keys' version moves on; the one before is kept to open.
	next := randomBytes(t, KeySize)
	rotated, err := NewLocalKeySourceWithVersion(2, next)
	if err != nil {
		t.Fatal(err)
	}
	if err := rotated.AddPrevious(1, root); err != nil {
		t.Fatal(err)
	}
	store.SetKeySource(rotated)
	stats, err := store.Rewrap(ctx, RewrapOptions{Daemon: "host-a"})
	if err != nil {
		t.Fatalf("re-wrap: %v", err)
	}
	if stats.Manifests != 2 || stats.Records != 1 || stats.OldKeysRemaining != 0 {
		t.Fatalf("the re-wrap: %+v", stats)
	}
	record, _, err := store.Latest(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if record.KID != k1.KID || record.Snapshot != diskID || record.MemorySnapshot != memID {
		t.Fatalf("the record after the re-wrap: kid %s, disk %q, memory %q", record.KID, record.Snapshot, record.MemorySnapshot)
	}
	image, _, err := store.Manifest(ctx, memID)
	if err != nil || image.DiskSnapshot != diskID || image.KID != k1.KID {
		t.Fatalf("the memory image after the re-wrap: %v, %+v", err, image)
	}
}
