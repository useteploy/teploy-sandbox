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
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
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

// A stop's memory image whose pass answers "pending" (a collection is
// mid-decision on it) holds the whole stop: the disk snapshot asked for
// stays under the old key with it, and the record with both. Moved alone,
// the disk snapshot would leave the record under the old key naming, under
// the new one, one object of the stop, which no resume led by the record
// could open. Once the image can move, a retried re-key of the stop moves
// the three.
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
	memoryStop(t, store, &k1, runID, diskID, memID, "memory-of-a-pending-condemnation")
	// A collection mid-decision on the image: its manifest copied to
	// "condemned", its deletion not yet decided.
	raw, err := objs.Get(ctx, store.manifestKey(memID), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := objs.Put(ctx, store.condemnedKey(memID), raw, s3.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	kid := func(id string) string {
		manifest, _, err := store.Manifest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return manifest.KID
	}
	for _, try := range []string{"with a decision pending on the image", "retried with the decision still pending"} {
		res, err := store.RekeySnapshot(ctx, RekeySnapshotRequest{ID: diskID, NewHold: &k2, Grace: time.Hour})
		if err != nil || res.Status != RekeyPending || res.OldKeysRemaining == 0 {
			t.Fatalf("%s: %+v, %v", try, res, err)
		}
		record, _, err := store.Latest(ctx, runID)
		if err != nil {
			t.Fatal(err)
		}
		if kid(diskID) != k1.KID || kid(memID) != k1.KID || record.KID != k1.KID {
			t.Fatalf("%s: disk %s, memory %s, record %s; the three were to stay under the old key %s",
				try, kid(diskID), kid(memID), record.KID, k1.KID)
		}
	}

	// The decision over: the retried re-key moves the image, the disk
	// snapshot, and the record with them.
	if err := objs.Delete(ctx, store.condemnedKey(memID)); err != nil {
		t.Fatal(err)
	}
	res, err := store.RekeySnapshot(ctx, RekeySnapshotRequest{ID: diskID, NewHold: &k2, Grace: time.Hour})
	if err != nil || res.Status != RekeyDone || res.OldKeysRemaining != 0 {
		t.Fatalf("the retried re-key: %+v, %v", res, err)
	}
	record, _, err := store.Latest(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if disk, image := kid(diskID), kid(memID); disk != k2.KID || image != k2.KID || record.KID != k2.KID || record.MemorySnapshot != memID {
		t.Fatalf("after the retry: disk %s, memory %s, record %s naming memory %q", disk, image, record.KID, record.MemorySnapshot)
	}
}

// In local key custody a bulk re-key mints its own keys: one per run, so
// a stop's disk snapshot, its memory image and the record naming both end
// under one key, whichever of the two the pass visits first. (Minted per
// object, the record followed whichever was visited last, and a resume,
// expecting the record's key, was refused the image.)
func TestABulkRekeyInLocalModeKeepsAStopsDiskMemoryAndRecordUnderOneKey(t *testing.T) {
	for name, ids := range map[string][3]string{
		"the image visited first": {"01JRVB20000000000000000001", "01jrvb20mem000000000000001", "01jrvb21dsk000000000000001"},
		"the disk visited first":  {"01JRVB20000000000000000001", "01jrvb21mem000000000000001", "01jrvb20dsk000000000000001"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			objs := offhosttest.NewMemory()
			store, _, src := newCustodyMemoryStore(t, objs)
			runID, memID, diskID := ids[0], ids[1], ids[2]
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
			// The stop's pass moves its image, so the image's own turn
			// finds it done already; the record is written once.
			if stats.Rekeyed != 1 || stats.Already != 1 || stats.RecordsRewritten != 1 || stats.OldKeysRemaining != 0 {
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
		})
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

// keyRig is a store in local key custody, and what its tests keep asking
// for: an object's key, and a run's record.
type keyRig struct {
	ctx   context.Context
	objs  *offhosttest.Memory
	store *Store
	src   *LocalKeySource
}

func newKeyRig(t *testing.T) *keyRig {
	t.Helper()
	objs := offhosttest.NewMemory()
	store, _, src := newCustodyMemoryStore(t, objs)
	return &keyRig{ctx: context.Background(), objs: objs, store: store, src: src}
}

func (r *keyRig) kid(t *testing.T, id string) string {
	t.Helper()
	manifest, _, err := r.store.Manifest(r.ctx, id)
	if err != nil {
		t.Fatalf("manifest %s: %v", id, err)
	}
	return manifest.KID
}

func (r *keyRig) record(t *testing.T, runID string) *Record {
	t.Helper()
	record, _, err := r.store.LatestPublic(r.ctx, runID)
	if err != nil {
		t.Fatalf("record %s: %v", runID, err)
	}
	return record
}

// id26 is a snapshot ID of 26 characters from a prefix shorter than that:
// the repository's IDs are strict about their shape, and a hand-typed one
// is where these tests went wrong before.
func id26(prefix, last string) string { return prefix + strings.Repeat("0", 25-len(prefix)) + last }

const (
	revRun  = "01JREVR0000000000000000001"
	revDisk = "01jrevrdsk0000000000000001"
	revMem  = "01jrevrmem0000000000000001"
)

// What a record's public section names as a stop's memory image is held
// to what stands. A record that names the stop snapshot itself as its
// memory image would send the re-key into itself, for an ID whose lock it
// holds: the named "image" is refused as no image, and the disk snapshot
// is re-keyed as any other.
func TestARecordNamingItsDiskAsItsMemoryIsNoLoopForTheRekey(t *testing.T) {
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
	if _, err := r.store.UploadV2(r.ctx, Manifest{ID: revDisk, Purpose: PurposeStop, Run: revRun, Tenant: "acme", GUID: "42"}, &k1, strings.NewReader("disk")); err != nil {
		t.Fatal(err)
	}
	if err := r.store.AdvanceV2(r.ctx, Record{
		Run: revRun, Generation: 1, State: RecordStopped, Tenant: "acme",
		Snapshot: revDisk, MemorySnapshot: revDisk, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-a", false); err != nil {
		t.Skipf("the record writer refuses a record that names its disk as its memory: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the re-key of the disk snapshot: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the re-key did not return: it called itself for the ID whose lock it holds")
	}
	// The disk snapshot moved, once, and nothing names it as a memory image
	// that was followed: the record says what it said, under the new key.
	if got := r.kid(t, revDisk); got != k2.KID {
		t.Fatalf("the disk snapshot is under %s, want %s", got, k2.KID)
	}
	if record := r.record(t, revRun); record.KID != k2.KID || record.MemorySnapshot != revDisk {
		t.Fatalf("the record: %+v", record)
	}
}

// The memory image of a stop, re-keyed by itself, moves the stop's disk
// snapshot with it, and the record last: the two are one unit whichever
// is asked for. (Re-keying the image alone used to move the record and
// answer that nothing remained, with the disk whole under the old key.)
func TestRekeyingTheMemoryImageAloneMovesItsDiskSnapshotWithIt(t *testing.T) {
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
	res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revMem, NewHold: &k2, Grace: time.Hour})
	if err != nil {
		t.Fatalf("re-key of the memory image: %v", err)
	}
	record := r.record(t, revRun)
	if res.Status != RekeyDone || res.OldKeysRemaining != 0 || record.KID != k2.KID || r.kid(t, revDisk) != k2.KID || r.kid(t, revMem) != k2.KID {
		t.Fatalf("after re-keying the image alone: %+v; record %s, disk %s, image %s (was %s, now %s)",
			res, record.KID, r.kid(t, revDisk), r.kid(t, revMem), k1.KID, k2.KID)
	}
}

// A memory image that cannot be used is no reason to leave a stop half
// re-keyed. One that is not whole stays under the old key and is counted;
// one that is gone leaves nothing to count; the disk snapshot and the
// record move either way, and the route for the disk answers for the disk.
func TestAMemoryImageThatCannotBeUsedDoesNotStopItsStopReKeying(t *testing.T) {
	for name, gone := range map[string]bool{"a chunk gone": false, "the image gone": true} {
		t.Run(name, func(t *testing.T) {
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
			uploaded := memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
			if err := r.objs.Delete(r.ctx, r.store.chunkKey(revMem, uploaded.Attempt, 0)); err != nil {
				t.Fatal(err)
			}
			if gone {
				if err := r.objs.Delete(r.ctx, r.store.manifestKey(revMem)); err != nil {
					t.Fatal(err)
				}
			}
			res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour})
			if err != nil {
				t.Fatalf("the re-key of the stop: %v", err)
			}
			record := r.record(t, revRun)
			if record.KID != k2.KID || r.kid(t, revDisk) != k2.KID {
				t.Fatalf("the record %s and the disk %s after the re-key: both were to move to %s", record.KID, r.kid(t, revDisk), k2.KID)
			}
			want := 1
			if gone {
				want = 0
			} else if got := r.kid(t, revMem); got != k1.KID {
				t.Fatalf("the damaged image moved to %s", got)
			}
			if res.OldKeysRemaining != want || (want == 1 && !strings.Contains(res.Reason, revMem)) {
				t.Fatalf("the answer counts %d under the old key (%q), want %d", res.OldKeysRemaining, res.Reason, want)
			}
			svc := NewService(r.store, newPool(), Config{Daemon: "host-a"}, quiet())
			if _, err := svc.RekeySnapshot(r.ctx, revDisk, run.RekeySnapshotRequest{}); errors.Is(err, run.ErrNotFound) {
				t.Fatalf("the route answers that the disk snapshot is not found: %v", err)
			}
		})
	}
}

// A run whose newest record is running on another host keeps that record:
// the objects move under the new key, as a disk snapshot always did, and
// the one record left under the old key is counted once.
func TestARekeyLeavesARunningRecordOnAnotherHostAlone(t *testing.T) {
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
	if err := r.store.AdvanceV2(r.ctx, Record{
		Run: revRun, Generation: 2, State: RecordRunning, Tenant: "acme",
		Snapshot: revDisk, MemorySnapshot: revMem, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-b", false); err != nil {
		t.Fatal(err)
	}
	res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	record := r.record(t, revRun)
	if record.KID != k1.KID || record.State != RecordRunning || record.Generation != 2 {
		t.Fatalf("the running record was rewritten: %+v", record)
	}
	if r.kid(t, revDisk) != k2.KID || r.kid(t, revMem) != k2.KID {
		t.Fatalf("the objects did not move: disk %s, image %s", r.kid(t, revDisk), r.kid(t, revMem))
	}
	if res.OldKeysRemaining != 1 {
		t.Fatalf("one record is left under the old key, and the answer counts %d (%q)", res.OldKeysRemaining, res.Reason)
	}
}

// The image a re-key follows is the one the run's newest record names
// beside the disk snapshot being re-keyed, no other: a destroyed run's
// record names none, and an older disk snapshot's re-key does not take
// an image that pairs with a newer stop.
func TestARekeyFollowsOnlyTheImageOfTheStopItMoves(t *testing.T) {
	for name, destroyed := range map[string]bool{"a destroyed run": true, "an older disk snapshot": false} {
		t.Run(name, func(t *testing.T) {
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
			const older = "01jrevrdsk0000000000000002"
			memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
			asked := revDisk
			if destroyed {
				if err := r.store.AdvanceV2(r.ctx, Record{Run: revRun, Generation: 2, State: RecordDestroyed, Tenant: "acme"}, nil, "host-a", false); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := r.store.UploadV2(r.ctx, Manifest{ID: older, Purpose: PurposeStop, Run: revRun, Tenant: "acme", GUID: "41"}, &k1, strings.NewReader("an older disk")); err != nil {
					t.Fatal(err)
				}
				asked = older
			}
			res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: asked, NewHold: &k2, Grace: time.Hour})
			if err != nil {
				t.Fatalf("re-key of %s: %v", asked, err)
			}
			if got := r.kid(t, revMem); got != k1.KID {
				t.Fatalf("the memory image %s was moved to %s by the re-key of %s, which it does not pair with", revMem, got, asked)
			}
			if res.OldKeysRemaining != 0 || res.RecordGeneration != 0 {
				t.Fatalf("the answer: %+v", res)
			}
		})
	}
}

// An image's upload that finds its own manifest standing (a stop retried
// after the image went up) answers with the stream hash again: the record
// it writes has to name a stream a resume will hold the image to.
func TestARetriedMemoryUploadStillAnswersWithItsStreamHash(t *testing.T) {
	ctx := context.Background()
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	svc := NewService(r.store, newPool(), Config{Daemon: "host-a"}, quiet())
	var first string
	for try := range 2 {
		res, err := svc.UploadMemory(ctx, run.UploadMemoryRequest{ID: revMem, Run: revRun, DiskID: revDisk, DiskGUID: "42", Tenant: "acme", Key: k1.Wrapped}, strings.NewReader("the-guest-s-memory"))
		if err != nil {
			t.Fatalf("upload %d: %v", try, err)
		}
		if len(res.StreamSHA256) != 64 {
			t.Fatalf("upload %d answered with the stream hash %q", try, res.StreamSHA256)
		}
		if try == 0 {
			first = res.StreamSHA256
		} else if res.StreamSHA256 != first {
			t.Fatalf("the retried upload answered %s, the first %s", res.StreamSHA256, first)
		}
	}
	// And without key custody.
	fmk := testKeyring(t, 1)
	v1 := NewStore(offhosttest.NewMemory(), "fleet", fmk, quiet())
	v1.ChunkBytes = 4096
	v1svc := NewService(v1, newPool(), Config{Daemon: "host-a"}, quiet())
	key, err := fmk.NewKey(revRun)
	if err != nil {
		t.Fatal(err)
	}
	for try := range 2 {
		res, err := v1svc.UploadMemory(ctx, run.UploadMemoryRequest{ID: revMem, Run: revRun, DiskID: revDisk, DiskGUID: "42", Key: key.Wrapped}, strings.NewReader("the-guest-s-memory"))
		if err != nil {
			t.Fatalf("v1 upload %d: %v", try, err)
		}
		if len(res.StreamSHA256) != 64 {
			t.Fatalf("v1 upload %d answered with the stream hash %q", try, res.StreamSHA256)
		}
	}
}

// A memory image already under the new key, with the stop's record still
// under the old one (a pass cut short after the image and the disk
// moved), takes the record with it when its re-key is asked for again.
func TestARetriedRekeyOfAMemoryImageMovesTheRecordLeftBehind(t *testing.T) {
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
	cut := errors.New("cut short before the record was written")
	if _, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revMem, NewHold: &k2, Grace: time.Hour, StepHook: func(step int) error {
		if step == 7 {
			return cut
		}
		return nil
	}}); !errors.Is(err, cut) {
		t.Fatalf("the cut-short pass: %v", err)
	}
	if record := r.record(t, revRun); r.kid(t, revDisk) != k2.KID || r.kid(t, revMem) != k2.KID || record.KID != k1.KID {
		t.Fatalf("after the cut-short pass: disk %s, image %s, record %s", r.kid(t, revDisk), r.kid(t, revMem), record.KID)
	}
	res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revMem, NewHold: &k2, Grace: time.Hour})
	if err != nil || res.Status != RekeyAlready || res.OldKeysRemaining != 0 {
		t.Fatalf("the retried re-key: %+v, %v", res, err)
	}
	if record := r.record(t, revRun); record.KID != k2.KID || record.MemorySnapshot != revMem {
		t.Fatalf("after the retry: %+v", record)
	}
}

// A bulk pass by key ID finishes a record its earlier pass left under the
// old key after both of the stop's objects had moved (a pass cut short
// before the record was written): nothing under that key is selected any
// more, so the record itself is what the pass goes by. It moves onto the
// key its objects already share; they are not transcoded again.
func TestABulkRekeyByKeysFinishesARecordLeftUnderTheOldKey(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	cut := errors.New("cut short before the record was written")
	if _, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revDisk, Grace: time.Hour, StepHook: func(step int) error {
		if step == 7 {
			return cut
		}
		return nil
	}}); !errors.Is(err, cut) {
		t.Fatalf("the cut-short pass: %v", err)
	}
	if record := r.record(t, revRun); record.KID != k1.KID || r.kid(t, revDisk) == k1.KID || r.kid(t, revMem) == k1.KID {
		t.Fatalf("after the cut-short pass: disk %s, image %s, record %s (old key %s)", r.kid(t, revDisk), r.kid(t, revMem), record.KID, k1.KID)
	}
	disk, image := r.kid(t, revDisk), r.kid(t, revMem)
	stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil {
		t.Fatalf("RekeyBulk: %v", err)
	}
	record := r.record(t, revRun)
	if stats.OldKeysRemaining != 0 || record.KID == k1.KID || record.KID != r.kid(t, revDisk) || record.KID != r.kid(t, revMem) {
		t.Fatalf("after the bulk pass: %+v; record %s, disk %s, image %s", stats, record.KID, r.kid(t, revDisk), r.kid(t, revMem))
	}
	if r.kid(t, revDisk) != disk || r.kid(t, revMem) != image {
		t.Fatalf("the stop's objects, already off the old key, were transcoded again to move the record: disk %s -> %s, image %s -> %s",
			disk, r.kid(t, revDisk), image, r.kid(t, revMem))
	}
}

// A memory image asked for by itself whose disk snapshot is gone (the
// record still names the two) moves alone: nothing of the disk is under
// the old key to count.
func TestRekeyingAnImageWhoseDiskSnapshotIsGone(t *testing.T) {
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
	if err := r.objs.Delete(r.ctx, r.store.manifestKey(revDisk)); err != nil {
		t.Fatal(err)
	}
	res, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revMem, NewHold: &k2, Grace: time.Hour})
	if err != nil || res.OldKeysRemaining != 0 {
		t.Fatalf("the re-key of the image: %+v, %v", res, err)
	}
	record := r.record(t, revRun)
	if r.kid(t, revMem) != k2.KID || record.KID != k2.KID {
		t.Fatalf("image %s, record %s, want %s", r.kid(t, revMem), record.KID, k2.KID)
	}
}

// stopsPair holds what a record names as a stop's memory image to what
// stands: a disk snapshot named as one is no image, whatever its ID.
// (Two guards stand in front of this for a record a daemon could write;
// this is the one that asks what the object is.)
func TestStopsPairRefusesADiskSnapshotNamedAsAMemoryImage(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	const other = "01jrevrdsk0000000000000002"
	for _, id := range []string{revDisk, other} {
		if _, err := r.store.UploadV2(r.ctx, Manifest{ID: id, Purpose: PurposeStop, Run: revRun, Tenant: "acme", GUID: "42"}, &k1, strings.NewReader("disk")); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.store.AdvanceV2(r.ctx, Record{
		Run: revRun, Generation: 1, State: RecordStopped, Tenant: "acme",
		Snapshot: revDisk, MemorySnapshot: other, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-a", false); err != nil {
		t.Fatalf("the record writer: %v", err)
	}
	manifest, _, err := r.store.Manifest(r.ctx, revDisk)
	if err != nil {
		t.Fatal(err)
	}
	if followed, ok, err := r.store.stopsPair(r.ctx, manifest, revDisk, false); err != nil || ok || followed != "" {
		t.Fatalf("a disk snapshot named as the memory image is followed as %q (%t, %v)", followed, ok, err)
	}
}

// An upload that finds a manifest already standing under the image's ID,
// and opening under a key this host holds, takes it as its own only when
// it is a memory image paired with the disk snapshot asked for.
func TestAnUploadDoesNotTakeAnotherStopsImageStandingUnderItsID(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	const otherDisk = "01jrevrdsk0000000000000002"
	if _, err := r.store.UploadV2(r.ctx, Manifest{ID: revMem, Purpose: PurposeMemory, Run: revRun, Tenant: "acme", DiskSnapshot: otherDisk, GUID: "42"}, &k1, strings.NewReader("another stop's memory")); err != nil {
		t.Fatal(err)
	}
	svc := NewService(r.store, newPool(), Config{Daemon: "host-a"}, quiet())
	if _, err := svc.UploadMemory(r.ctx, run.UploadMemoryRequest{ID: revMem, Run: revRun, DiskID: revDisk, DiskGUID: "42", Tenant: "acme", Key: k1.Wrapped}, strings.NewReader("the guest's memory")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("an upload that found another stop's image under its ID: %v, want ErrCorrupt", err)
	}
}

// Collection keeps a memory image while the run's newest record names it
// beside the disk snapshot the image pairs with, and no longer: named
// beside another disk snapshot, it is kept by nothing, and it keeps
// nothing: not the disk snapshot it pairs with, which the record does not
// name.
func TestCollectionKeepsAMemoryImageOnlyBesideTheDiskItPairsWith(t *testing.T) {
	r := newKeyRig(t)
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	r.store.now = func() time.Time { return clock }
	r.objs.Now = func() time.Time { return clock }
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	const otherDisk = "01jrevrdsk0000000000000002"
	if _, err := r.store.UploadV2(r.ctx, Manifest{ID: revMem, Purpose: PurposeMemory, Run: revRun, Tenant: "acme", DiskSnapshot: revDisk, GUID: "42"}, &k1, strings.NewReader("memory")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.UploadV2(r.ctx, Manifest{ID: otherDisk, Purpose: PurposeStop, Run: revRun, Tenant: "acme", GUID: "43"}, &k1, strings.NewReader("another disk")); err != nil {
		t.Fatal(err)
	}
	if err := r.store.AdvanceV2(r.ctx, Record{
		Run: revRun, Generation: 1, State: RecordStopped, Tenant: "acme",
		Snapshot: otherDisk, MemorySnapshot: revMem, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-a", false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		clock = clock.Add(2 * time.Hour)
		if _, err := r.store.Collect(r.ctx, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if there, _ := r.store.HasSnapshot(r.ctx, revMem); there {
		t.Fatal("a memory image named beside a disk snapshot it does not pair with was kept")
	}
	if there, _ := r.store.HasSnapshot(r.ctx, otherDisk); !there {
		t.Fatal("the disk snapshot the record names was collected")
	}
	if there, _ := r.store.HasSnapshot(r.ctx, revDisk); there {
		t.Fatal("the disk snapshot the image pairs with, which the record does not name, was kept")
	}
}

// collectClock is a clock for a store and its bucket that, once, does
// something just before a collection looks at what changed since it
// read. A collection asks the store's clock twice: at its start, and at
// that look.
type collectClock struct {
	now      time.Time
	inject   func()
	injected bool
	looks    int
}

func (c *collectClock) store() time.Time {
	c.looks++
	if c.looks == 2 && c.inject != nil {
		c.injected = true
		c.inject()
	}
	return c.now
}

func (c *collectClock) bucket() time.Time { return c.now }

// arm makes the next collection the one something happens in.
func (c *collectClock) arm(inject func()) {
	c.inject, c.injected, c.looks = inject, false, 0
	c.now = c.now.Add(2 * time.Hour)
}

// A record written while a collection is reading names a memory image the
// collection had found unreferenced: the image is kept for that record.
func TestAMemoryImageNamedByARecordWrittenDuringACollectionIsSpared(t *testing.T) {
	r := newKeyRig(t)
	clock := &collectClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	r.store.now = clock.store
	r.objs.Now = clock.bucket
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	// A newer record drops the image: it is unreferenced.
	if err := r.store.AdvanceV2(r.ctx, Record{
		Run: revRun, Generation: 2, State: RecordStopped, Tenant: "acme",
		Snapshot: revDisk, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-a", false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.Collect(r.ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	clock.arm(func() {
		if err := r.store.AdvanceV2(r.ctx, Record{
			Run: revRun, Generation: 3, State: RecordStopped, Tenant: "acme",
			Snapshot: revDisk, MemorySnapshot: revMem, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
		}, &k1, "host-a", false); err != nil {
			t.Errorf("the record written during the collection: %v", err)
		}
	})
	stats, err := r.store.Collect(r.ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !clock.injected || stats.Spared == 0 {
		t.Fatalf("the collection: spared %d, injected %t, looks %d (%+v)", stats.Spared, clock.injected, clock.looks, stats)
	}
	if there, _ := r.store.HasSnapshot(r.ctx, revMem); !there {
		t.Fatal("the memory image a record written during the collection names was collected")
	}
}

// A memory image uploaded while a collection is reading pairs with a disk
// snapshot the collection had found unreferenced: the disk snapshot is
// kept for that image.
func TestADiskSnapshotANewMemoryImagePairsWithIsSpared(t *testing.T) {
	r := newKeyRig(t)
	clock := &collectClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	r.store.now = clock.store
	r.objs.Now = clock.bucket
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	if err := r.store.AdvanceV2(r.ctx, Record{Run: revRun, Generation: 2, State: RecordDestroyed, Tenant: "acme"}, nil, "host-a", false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.Collect(r.ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	const freshImage = "01jrevrmem0000000000000002"
	clock.arm(func() {
		if _, err := r.store.UploadV2(r.ctx, Manifest{ID: freshImage, Purpose: PurposeMemory, Run: revRun, Tenant: "acme", DiskSnapshot: revDisk, GUID: "42"}, &k1, strings.NewReader("a new memory image")); err != nil {
			t.Errorf("the image uploaded during the collection: %v", err)
		}
	})
	stats, err := r.store.Collect(r.ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !clock.injected || stats.Spared == 0 {
		t.Fatalf("the collection: spared %d, injected %t, looks %d (%+v)", stats.Spared, clock.injected, clock.looks, stats)
	}
	if there, _ := r.store.HasSnapshot(r.ctx, revDisk); !there {
		t.Fatal("the disk snapshot a memory image uploaded during the collection pairs with was collected")
	}
	if there, _ := r.store.HasSnapshot(r.ctx, revMem); there {
		t.Fatal("the destroyed run's own memory image was kept")
	}
}

// Two re-keys asked for at once, one for each half of a stop, both end.
// Each takes the locks of the pair, in one order whichever half it was
// asked for; each holding one and wanting the other, they would wait for
// each other for ever.
func TestTwoRekeysOfOneStopsHalvesAskedForAtOnceBothEnd(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	for range 20 {
		done := make(chan error, 2)
		go func() {
			_, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revDisk, Grace: time.Hour})
			done <- err
		}()
		go func() {
			_, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revMem, Grace: time.Hour})
			done <- err
		}()
		for range 2 {
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("one of the two re-keys: %v", err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("two re-keys of one stop's halves, asked for at once, did not both return")
			}
		}
	}
	record := r.record(t, revRun)
	if record.KID == k1.KID || record.KID != r.kid(t, revDisk) || record.KID != r.kid(t, revMem) {
		t.Fatalf("after twenty rounds: record %s, disk %s, image %s (was %s)", record.KID, r.kid(t, revDisk), r.kid(t, revMem), k1.KID)
	}
}

// A bulk pass by key ID reaches a record running on another host three
// ways (the stop's disk snapshot, its memory image, and the record
// itself, left under the old key once its objects moved). One record is
// counted once, and a later pass does not transcode the stop's objects
// again for as long as the run runs elsewhere.
func TestABulkPassCountsARunningRecordOnce(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	if err := r.store.AdvanceV2(r.ctx, Record{
		Run: revRun, Generation: 2, State: RecordRunning, Tenant: "acme",
		Snapshot: revDisk, MemorySnapshot: revMem, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-b", false); err != nil {
		t.Fatal(err)
	}
	stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if stats.OldKeysRemaining != 1 || stats.RecordsRewritten != 0 {
		t.Fatalf("the first pass: %+v", stats)
	}
	if record := r.record(t, revRun); record.KID != k1.KID || record.State != RecordRunning {
		t.Fatalf("the running record was rewritten: %+v", record)
	}
	disk, image := r.kid(t, revDisk), r.kid(t, revMem)
	stats, err = r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if stats.OldKeysRemaining != 1 || stats.Rekeyed != 0 {
		t.Fatalf("the second pass: %+v", stats)
	}
	if r.kid(t, revDisk) != disk || r.kid(t, revMem) != image {
		t.Fatalf("the second pass transcoded the stop's objects again: disk %s -> %s, image %s -> %s", disk, r.kid(t, revDisk), image, r.kid(t, revMem))
	}
}

// An image that cannot be used counts once in a bulk pass, whichever of
// the stop's halves says so, and once on the next. Asked for by the single
// route, a disk snapshot already under the key answers as it did before it
// moved: the image is still left, and still counted.
func TestABulkPassCountsAnUnusableImageOnce(t *testing.T) {
	for name, ids := range map[string][2]string{
		"the disk snapshot visited first": {revDisk, revMem},
		"the image visited first":         {"01jrevrdsk0000000000000002", "01jrevrdsk0000000000000001"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newKeyRig(t)
			diskID, memID := ids[0], ids[1]
			k1, err := r.src.Mint("acme", revRun)
			if err != nil {
				t.Fatal(err)
			}
			defer k1.Zero()
			uploaded := memoryStop(t, r.store, &k1, revRun, diskID, memID, "memory")
			if err := r.objs.Delete(r.ctx, r.store.chunkKey(memID, uploaded.Attempt, 0)); err != nil {
				t.Fatal(err)
			}
			for pass := 1; pass <= 2; pass++ {
				stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
				if err != nil {
					t.Fatal(err)
				}
				if stats.OldKeysRemaining != 1 || stats.Unusable != 1 {
					t.Fatalf("pass %d: %+v", pass, stats)
				}
			}
		})
	}
	t.Run("the disk snapshot asked for twice", func(t *testing.T) {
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
		uploaded := memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
		if err := r.objs.Delete(r.ctx, r.store.chunkKey(revMem, uploaded.Attempt, 0)); err != nil {
			t.Fatal(err)
		}
		asked := RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour}
		for pass := 1; pass <= 2; pass++ {
			res, err := r.store.RekeySnapshot(r.ctx, asked)
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != RekeyPending || res.OldKeysRemaining != 1 || res.Left != revMem || res.LeftRemaining != 1 || res.Pair != revMem || res.RecordRemaining != 0 {
				t.Fatalf("the %d. ask: %+v", pass, res)
			}
			if r.kid(t, revDisk) != k2.KID || r.kid(t, revMem) != k1.KID || r.record(t, revRun).KID != k2.KID {
				t.Fatalf("the %d. ask: disk %s, image %s, record %s", pass, r.kid(t, revDisk), r.kid(t, revMem), r.record(t, revRun).KID)
			}
		}
	})
}

// A chunk missing as a pass read a pair may be the work of another re-key,
// which moved it and deleted the attempt that was being read. That is
// told apart from an image that cannot be used: the sound image is moved
// from where it now stands, and the three end under one key. (Two hosts
// of one fleet, each re-keying the stop with its own key.)
func TestAPairMovedByAnotherReKeyAsItWasReadIsMovedFromWhereItStands(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	hostA, fmk, src := newCustodyMemoryStore(t, objs)
	faulty := offhosttest.NewFaulty(objs)
	hostB := NewStore(faulty, "fleet", fmk, slog.New(slog.NewTextHandler(io.Discard, nil)))
	hostB.ChunkBytes, hostB.Parallel = 4096, 2
	hostB.conditional, hostB.conditionalPutMatch, hostB.conditionalDeleteMatch = true, true, true
	hostB.SetKeySource(src)

	k1, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	kA, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer kA.Zero()
	kB, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer kB.Zero()
	memory := "memory-that-is-whole-throughout"
	uploaded := memoryStop(t, hostA, &k1, revRun, revDisk, revMem, memory)

	// Host B has read the image's manifest; then host A moves the image
	// and is cut short before the disk snapshot.
	cut := errors.New("host A cut short after the image moved")
	var once sync.Once
	firstChunk := hostB.chunkKey(revMem, uploaded.Attempt, 0)
	faulty.Set(func(f *offhosttest.Faulty) {
		f.GetErr = func(key string) error {
			if key != firstChunk {
				return nil
			}
			once.Do(func() {
				_, err := hostA.RekeySnapshot(ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kA, Grace: time.Hour, StepHook: func(step int) error {
					if step == 2 {
						return cut
					}
					return nil
				}})
				if !errors.Is(err, cut) {
					t.Errorf("host A's pass: %v", err)
				}
			})
			return nil
		}
	})
	res, err := hostB.RekeySnapshot(ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &kB, Grace: time.Hour})
	if err != nil {
		t.Fatalf("host B's pass: %v", err)
	}
	if res.OldKeysRemaining != 0 {
		t.Fatalf("host B answered %+v", res)
	}
	kid := func(id string) string {
		manifest, _, err := hostA.Manifest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return manifest.KID
	}
	record, _, err := hostA.LatestPublic(ctx, revRun)
	if err != nil {
		t.Fatal(err)
	}
	if kid(revDisk) != kB.KID || kid(revMem) != kB.KID || record.KID != kB.KID {
		t.Fatalf("disk %s, image %s, record %s: the three were to end under host B's key %s", kid(revDisk), kid(revMem), record.KID, kB.KID)
	}
	// The resume the record leads gets the image.
	svc := NewService(hostA, newPool(), Config{Daemon: "host-a"}, quiet())
	var got bytes.Buffer
	if err := svc.DownloadMemory(ctx, run.DownloadMemoryRequest{
		ID: revMem, Run: revRun, DiskID: revDisk, Tenant: "acme",
		ExpectKID: record.KID, ExpectStreamSHA256: uploaded.StreamSHA256,
	}, &got); err != nil || got.String() != memory {
		t.Fatalf("the resume the record leads: %v, %q", err, got.String())
	}
}

// A run written without key custody, with a memory image, migrates whole
// under one key: the bulk pass, and each single route, on a daemon that
// has legacy read on and on one that has not (the request's Legacy is
// what allows the pair to be read).
func TestALegacyRunWithAMemoryImageMigratesWhole(t *testing.T) {
	const tenant = "acme"
	setup := func(t *testing.T, marked bool) (*Store, *offhosttest.Memory) {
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
		if err := v1.Advance(ctx, Record{
			Run: revRun, Generation: 1, State: RecordStopped, Snapshot: revDisk, MemorySnapshot: revMem,
			Payload: json.RawMessage(`{"id":"` + revRun + `","state":"stopped"}`),
		}, key, "host-a", false); err != nil {
			t.Fatal(err)
		}
		if marked {
			store.SetLegacyRuns(map[string]bool{revRun: true})
			store.SetLegacyRead(true)
		}
		return store, objs
	}
	version := func(t *testing.T, objs *offhosttest.Memory, key string) int {
		v, err := InspectEnvelopeVersion(objs.Raw(key))
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		return v
	}
	whole := func(t *testing.T, store *Store, objs *offhosttest.Memory) bool {
		dv, mv := version(t, objs, store.manifestKey(revDisk)), version(t, objs, store.manifestKey(revMem))
		gen, err := store.newest(context.Background(), revRun)
		if err != nil {
			t.Fatal(err)
		}
		rv := version(t, objs, store.recordKey(revRun, gen))
		if dv != EnvelopeVersionV2 || mv != EnvelopeVersionV2 || rv != EnvelopeVersionV2 {
			return false
		}
		disk, _, _ := store.Manifest(context.Background(), revDisk)
		image, _, _ := store.Manifest(context.Background(), revMem)
		record, _, err := store.LatestPublic(context.Background(), revRun)
		if err != nil {
			t.Fatal(err)
		}
		return disk.KID == image.KID && record.KID == disk.KID && record.MemorySnapshot == revMem && record.Tenant == tenant
	}
	for name, marked := range map[string]bool{"run marked legacy": true, "run not marked": false} {
		t.Run("bulk, "+name, func(t *testing.T) {
			store, objs := setup(t, marked)
			stats, err := store.RekeyBulk(context.Background(), RekeyBulkOptions{Legacy: true, Tenants: map[string]string{revRun: tenant}, Grace: time.Hour})
			if err != nil {
				t.Fatalf("RekeyBulk: %v", err)
			}
			if !whole(t, store, objs) || stats.OldKeysRemaining != 0 || stats.LegacyRemaining != 0 {
				t.Fatalf("the migration of one sound legacy stop: whole %t, %+v", whole(t, store, objs), stats)
			}
		})
		for _, asked := range []struct {
			name string
			id   string
		}{{"the disk snapshot", revDisk}, {"the memory image", revMem}} {
			t.Run("single, asked for "+asked.name+", "+name, func(t *testing.T) {
				store, objs := setup(t, marked)
				res, err := store.RekeySnapshot(context.Background(), RekeySnapshotRequest{ID: asked.id, Tenant: tenant, Legacy: true, Grace: time.Hour})
				if err != nil {
					t.Fatalf("RekeySnapshot: %v", err)
				}
				if !whole(t, store, objs) || res.OldKeysRemaining != 0 {
					t.Fatalf("whole %t, answered %+v", whole(t, store, objs), res)
				}
			})
		}
	}
}

// A record under an old key ID, forged for a run that does not exist and
// naming another run's snapshot, moves nothing: nothing of another run's
// is passed over for it, and the record alone is counted.
func TestAForgedLaggingRecordOverAnothersSnapshotMovesNothing(t *testing.T) {
	const forgedRun = "01JREVRFRG0000000000000001"
	for name, tenant := range map[string]string{"the victim's tenant": "acme", "another tenant": "evil"} {
		t.Run(name, func(t *testing.T) {
			r := newKeyRig(t)
			victim, err := r.src.Mint("acme", revRun)
			if err != nil {
				t.Fatal(err)
			}
			defer victim.Zero()
			if _, err := r.store.UploadV2(r.ctx, Manifest{ID: revDisk, Purpose: PurposeStop, Run: revRun, Tenant: "acme", GUID: "42"}, &victim, strings.NewReader("disk")); err != nil {
				t.Fatal(err)
			}
			before := r.objs.Raw(r.store.manifestKey(revDisk))
			old, err := r.src.Mint(tenant, forgedRun)
			if err != nil {
				t.Fatal(err)
			}
			defer old.Zero()
			if err := r.store.AdvanceV2(r.ctx, Record{
				Run: forgedRun, Generation: 1, State: RecordStopped, Tenant: tenant,
				Snapshot: revDisk, Payload: json.RawMessage(`{"id":"` + forgedRun + `"}`),
			}, &old, "host-x", false); err != nil {
				t.Fatalf("the forged record: %v", err)
			}
			stats, err := r.store.RekeyBulk(r.ctx, RekeyBulkOptions{KIDs: []string{old.KID}, Grace: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, r.objs.Raw(r.store.manifestKey(revDisk))) {
				t.Error("the victim's snapshot was rewritten by a pass led by a forged record")
			}
			// Exactly one object stands under the old key: the record.
			if stats.OldKeysRemaining != 1 || len(stats.Reasons) != 1 || !strings.HasPrefix(stats.Reasons[0], "record of "+forgedRun+":") {
				t.Fatalf("a forged record under the old key ID: %+v", stats)
			}
		})
	}
}

// A record left under the old key by a pass cut short before it, in
// pushed mode. A host that holds only the old key counts it, moves
// nothing, and asks for the key its objects are under; given that key, it
// finishes. A host that holds that key finishes it with no key given,
// from what was pushed to it. Nothing already under the key is transcoded
// again.
func TestALaggingRecordInPushedModeMovesWithTheKeyItsObjectsAreUnder(t *testing.T) {
	ctx := context.Background()
	cut := errors.New("cut")
	type rig struct {
		local  *Store
		pushed *Store
		k1, k2 HoldKey
		kid    func(string) string
	}
	// start leaves a stop whose two objects are under k2 and whose record
	// is under k1, on a host holding what held says.
	start := func(t *testing.T, held func(k1, k2 HoldKey) []HoldKey) rig {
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
		pushed := custodyStore(t, objs, fmk, pushedSource(t, held(k1, k2)...), true)
		if _, err := pushed.RekeySnapshot(ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour, StepHook: func(step int) error {
			if step == 7 {
				return cut
			}
			return nil
		}}); !errors.Is(err, cut) {
			t.Fatal(err)
		}
		if record, _, err := local.LatestPublic(ctx, revRun); err != nil || record.KID != k1.KID {
			t.Fatalf("after the pass cut short before the record: %v, %+v", err, record)
		}
		return rig{local: local, pushed: pushed, k1: k1, k2: k2, kid: func(id string) string {
			manifest, _, err := local.Manifest(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			return manifest.KID
		}}
	}
	byKeys := func(r rig) RekeyBulkOptions {
		return RekeyBulkOptions{KIDs: []string{r.k1.KID}, Grace: time.Hour}
	}
	under := func(t *testing.T, r rig, key HoldKey) {
		t.Helper()
		record, _, err := r.local.LatestPublic(ctx, revRun)
		if err != nil {
			t.Fatalf("the record of %s: %v", revRun, err)
		}
		if record.KID != key.KID {
			t.Fatalf("the record is under %s, not %s", record.KID, key.KID)
		}
	}
	t.Run("the host holds only the old key", func(t *testing.T) {
		r := start(t, func(k1, _ HoldKey) []HoldKey { return []HoldKey{k1} })
		disk, image := r.kid(revDisk), r.kid(revMem)
		stats, err := r.pushed.RekeyBulk(ctx, byKeys(r))
		var nk *NeedKeyError
		if !errors.As(err, &nk) || len(nk.Missing) != 1 || nk.Missing[0].KID != r.k2.KID {
			t.Fatalf("given nothing but the old key: %v, %+v", err, stats)
		}
		if stats.OldKeysRemaining != 1 || stats.RecordsRewritten != 0 {
			t.Fatalf("given nothing but the old key, one record is left and nothing else is: %+v", stats)
		}
		under(t, r, r.k1)
		if r.kid(revDisk) != disk || r.kid(revMem) != image {
			t.Fatal("the stop's objects were transcoded to move the record")
		}
		// Given the key its objects are under, it finishes.
		given := byKeys(r)
		given.NewKeys = map[string]HoldKey{revRun: r.k2}
		stats, err = r.pushed.RekeyBulk(ctx, given)
		if err != nil || stats.OldKeysRemaining != 0 || stats.RecordsRewritten != 1 {
			t.Fatalf("with the key: %v, %+v", err, stats)
		}
		under(t, r, r.k2)
		if r.kid(revDisk) != disk || r.kid(revMem) != image {
			t.Fatal("the stop's objects were transcoded to move the record")
		}
	})
	t.Run("the host holds the key its objects are under, and the pass is given none", func(t *testing.T) {
		r := start(t, func(k1, k2 HoldKey) []HoldKey { return []HoldKey{k1, k2} })
		disk, image := r.kid(revDisk), r.kid(revMem)
		stats, err := r.pushed.RekeyBulk(ctx, byKeys(r))
		if err != nil || stats.OldKeysRemaining != 0 || stats.RecordsRewritten != 1 || stats.Rekeyed != 0 {
			t.Fatalf("a host that holds the key its objects are under finishes the record: %v, %+v", err, stats)
		}
		under(t, r, r.k2)
		if r.kid(revDisk) != disk || r.kid(revMem) != image {
			t.Fatal("the stop's objects were transcoded again to move the record")
		}
		stats, err = r.pushed.RekeyBulk(ctx, byKeys(r))
		if err != nil || stats.OldKeysRemaining != 0 || stats.RecordsRewritten != 0 {
			t.Fatalf("with nothing left under the old key: %v, %+v", err, stats)
		}
	})
}

// The other half of a stop found after the pass took its locks (the pass
// could not tell of it before) is not transcoded under a lock the pass
// does not hold: held by another pass, it is left to that one.
func TestAPairHeldByAnotherPassIsLeftToIt(t *testing.T) {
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
	manifest, err := r.store.manifestForRekey(r.ctx, revDisk, false)
	if err != nil {
		t.Fatal(err)
	}
	unlock := r.store.lockRekey(revMem)
	defer unlock()
	pair, other, remaining, reason, err := r.store.movePair(r.ctx, RekeySnapshotRequest{ID: revDisk, NewHold: &k2, Grace: time.Hour}, manifest, revDisk, "acme", &k2, false, "", &rekeyKeys{})
	if err != nil || pair != pairPending || other != revMem || remaining != 1 || !strings.Contains(reason, "another pass") {
		t.Fatalf("the pair held by another pass: %d, %q, %d, %q, %v", pair, other, remaining, reason, err)
	}
	if r.kid(t, revMem) != k1.KID {
		t.Fatal("the image was moved without its lock")
	}
}

// The sort in lockRekeyPair. Each pass is held between the lock it takes
// first and the one it takes second, so that each is sure to hold one of
// the pair when it wants the other. Locked in one order, the second pass
// waits at its first lock for the object the first holds, and there is
// nothing to meet: both end. Locked each in the order it was asked for,
// the two meet, and each waits for the other for ever.
func TestTwoPassesAskedForOppositeHalvesMeetBetweenTheirLocksAndBothEnd(t *testing.T) {
	r := newKeyRig(t)
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	t.Cleanup(func() { rekeyBetweenLocks = nil })
	for round := 1; round <= 5; round++ {
		var between atomic.Int32
		meeting := make(chan struct{})
		var meet sync.Once
		rekeyBetweenLocks = func() {
			if between.Add(1) == 2 {
				meet.Do(func() { close(meeting) })
			}
			select {
			case <-meeting:
			case <-time.After(300 * time.Millisecond):
				// The other pass is waiting for the lock this one holds.
			}
		}
		done := make(chan error, 2)
		go func() {
			_, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revDisk, Grace: time.Hour})
			done <- err
		}()
		go func() {
			_, err := r.store.RekeySnapshot(r.ctx, RekeySnapshotRequest{ID: revMem, Grace: time.Hour})
			done <- err
		}()
		for range 2 {
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("round %d: one of the two re-keys: %v", round, err)
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("round %d: two passes, each holding one of the pair and wanting the other, did not return", round)
			}
		}
	}
	record := r.record(t, revRun)
	if record.KID == k1.KID || record.KID != r.kid(t, revDisk) || record.KID != r.kid(t, revMem) {
		t.Fatalf("after five rounds: record %s, disk %s, image %s (was %s)", record.KID, r.kid(t, revDisk), r.kid(t, revMem), k1.KID)
	}
}

// Collection keeps a memory image, past any grace, while the run's newest
// record names it beside the disk snapshot it pairs with: an image and
// its disk, both aged, both kept.
func TestCollectionKeepsAMemoryImageWhileTheRecordNamesItBesideItsDisk(t *testing.T) {
	r := newKeyRig(t)
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	r.store.now = func() time.Time { return clock }
	r.objs.Now = func() time.Time { return clock }
	k1, err := r.src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Zero()
	memoryStop(t, r.store, &k1, revRun, revDisk, revMem, "memory")
	for range 3 {
		clock = clock.Add(2 * time.Hour)
		if _, err := r.store.Collect(r.ctx, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{revDisk, revMem} {
		if there, _ := r.store.HasSnapshot(r.ctx, id); !there {
			t.Fatalf("%s, which the run's record names, was collected", id)
		}
	}
}

// A bulk pass for one tenant leaves another tenant's lagging record where
// it is, as it leaves that tenant's snapshots. A pass for all finishes it.
func TestABulkPassForOneTenantLeavesAnothersLaggingRecordAlone(t *testing.T) {
	ctx := context.Background()
	r := newKeyRig(t)
	type stop struct{ run, disk, mem string }
	stops := map[string]stop{
		"acme":  {revRun, revDisk, revMem},
		"other": {"01JREVR0000000000000000002", "01jrevrdsk0000000000000002", "01jrevrmem0000000000000002"},
	}
	oldKeys, newKeys := map[string]HoldKey{}, map[string]HoldKey{}
	var kids []string
	cut := errors.New("cut")
	for tenant, s := range stops {
		k1, err := r.src.Mint(tenant, s.run)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k1.Zero)
		k2, err := r.src.Mint(tenant, s.run)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k2.Zero)
		memoryStop(t, r.store, &k1, s.run, s.disk, s.mem, "memory")
		// Both objects move; the pass is cut short before the record.
		if _, err := r.store.RekeySnapshot(ctx, RekeySnapshotRequest{ID: s.disk, NewHold: &k2, Grace: time.Hour, StepHook: func(step int) error {
			if step == 7 {
				return cut
			}
			return nil
		}}); !errors.Is(err, cut) {
			t.Fatal(err)
		}
		oldKeys[tenant], newKeys[tenant] = k1, k2
		kids = append(kids, k1.KID)
	}
	recordKID := func(tenant string) string {
		record, _, err := r.store.LatestPublic(ctx, stops[tenant].run)
		if err != nil {
			t.Fatal(err)
		}
		return record.KID
	}
	stats, err := r.store.RekeyBulk(ctx, RekeyBulkOptions{KIDs: kids, Tenant: "acme", Grace: time.Hour})
	if err != nil || stats.RecordsRewritten != 1 || stats.OldKeysRemaining != 0 {
		t.Fatalf("the pass for one tenant: %v, %+v", err, stats)
	}
	if recordKID("acme") != newKeys["acme"].KID {
		t.Fatalf("the tenant asked for: its record is under %s", recordKID("acme"))
	}
	if recordKID("other") != oldKeys["other"].KID {
		t.Fatalf("a pass for one tenant moved another tenant's record, to %s", recordKID("other"))
	}
	stats, err = r.store.RekeyBulk(ctx, RekeyBulkOptions{KIDs: kids, Grace: time.Hour})
	if err != nil || stats.RecordsRewritten != 1 || stats.OldKeysRemaining != 0 || recordKID("other") != newKeys["other"].KID {
		t.Fatalf("the pass for all tenants: %v, %+v, record %s", err, stats, recordKID("other"))
	}
}

// A record of a run running on another host, left under the old key once
// its stop's objects moved, is reported by a host that holds no key that
// would move it: counted once, nothing transcoded, and no key asked for,
// since only the holder can move it.
func TestARunningRecordUnderAnOldKeyIsReportedWithoutAskingForAKey(t *testing.T) {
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
	if err := local.AdvanceV2(ctx, Record{
		Run: revRun, Generation: 2, State: RecordRunning, Tenant: "acme",
		Snapshot: revDisk, MemorySnapshot: revMem, Payload: json.RawMessage(`{"id":"` + revRun + `"}`),
	}, &k1, "host-b", false); err != nil {
		t.Fatal(err)
	}
	pushed := custodyStore(t, objs, fmk, pushedSource(t), true)
	stats, err := pushed.RekeyBulk(ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	if err != nil || stats.OldKeysRemaining != 1 || len(stats.Reasons) != 1 || !strings.Contains(stats.Reasons[0], "running") {
		t.Fatalf("a host holding no key of the run: %v, %+v", err, stats)
	}
	record, _, err := local.LatestPublic(ctx, revRun)
	if err != nil || record.KID != k1.KID || record.State != RecordRunning {
		t.Fatalf("the running record: %v, %+v", err, record)
	}
	for _, id := range []string{revDisk, revMem} {
		manifest, _, err := local.Manifest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if manifest.KID != k2.KID {
			t.Fatalf("%s was transcoded again: under %s", id, manifest.KID)
		}
	}
}

// A bulk pass on a host that holds no key of a stop counts what stands
// under the old key: the disk snapshot, the memory image, and the record
// that names them. It asks for the one key.
func TestABulkPassOnAHostHoldingNoKeyOfAStopCountsItsThreeObjects(t *testing.T) {
	ctx := context.Background()
	objs := offhosttest.NewMemory()
	local, fmk, src := newCustodyMemoryStore(t, objs)
	k1, err := src.Mint("acme", revRun)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k1.Zero)
	memoryStop(t, local, &k1, revRun, revDisk, revMem, "memory")
	pushed := custodyStore(t, objs, fmk, pushedSource(t), true)
	stats, err := pushed.RekeyBulk(ctx, RekeyBulkOptions{KIDs: []string{k1.KID}, Grace: time.Hour})
	var nk *NeedKeyError
	if !errors.As(err, &nk) || len(nk.Missing) != 1 || nk.Missing[0].KID != k1.KID {
		t.Fatalf("a host holding no key of the stop: %v, %+v", err, stats)
	}
	if stats.OldKeysRemaining != 3 || stats.Rekeyed != 0 || stats.RecordsRewritten != 0 {
		t.Fatalf("three objects stand under the old key: %+v", stats)
	}
}

// A chunk missing, and the manifest gone by the time it is looked at: the
// snapshot is reported gone, as one whose manifest was never there, and
// not as one that cannot be used. A memory image so gone, asked for by
// itself, is one its pass leaves (nothing under the old key names it), and
// the record still moves to the disk snapshot's key.
func TestASnapshotWhoseManifestIsGoneByTheTimeItsMissingChunkIsLookedAtIsGone(t *testing.T) {
	const otherDisk = "01jrevrdsk0000000000000002"
	for _, c := range []struct {
		name   string
		id     string
		paired bool
	}{{"a disk snapshot", otherDisk, false}, {"a memory image", revMem, true}} {
		t.Run(c.name, func(t *testing.T) {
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
			if _, err := local.UploadV2(ctx, Manifest{ID: otherDisk, Purpose: PurposeStop, Run: revRun, Tenant: "acme", GUID: "43"}, &k1, strings.NewReader("another disk")); err != nil {
				t.Fatal(err)
			}
			uploaded, _, err := local.Manifest(ctx, c.id)
			if err != nil {
				t.Fatal(err)
			}
			faulty := offhosttest.NewFaulty(objs)
			host := NewStore(faulty, "fleet", fmk, quiet())
			host.ChunkBytes, host.Parallel = 4096, 2
			host.conditional, host.conditionalPutMatch, host.conditionalDeleteMatch = true, true, true
			host.SetKeySource(src)
			var gone atomic.Bool
			faulty.Set(func(f *offhosttest.Faulty) {
				f.GetErr = func(key string) error {
					switch {
					case key == host.chunkKey(c.id, uploaded.Attempt, 0):
						gone.Store(true)
						return s3.ErrNotFound
					case gone.Load() && key == host.manifestKey(c.id):
						return s3.ErrNotFound
					}
					return nil
				}
			})
			res, err := host.RekeySnapshot(ctx, RekeySnapshotRequest{ID: c.id, NewHold: &k2, Grace: time.Hour})
			if !c.paired {
				// No half of a stop that has a memory image: the pass is
				// over, and the snapshot is gone.
				if !errors.Is(err, ErrNoSnapshot) {
					t.Fatalf("a snapshot whose chunk is missing and whose manifest is gone by then: %v, %+v", err, res)
				}
				return
			}
			if err != nil || res.Status != RekeyPending || res.Left != c.id || res.OldKeysRemaining != 0 || res.RecordGeneration == 0 {
				t.Fatalf("a memory image gone, asked for by itself: %+v, %v", res, err)
			}
			if record, _, err := local.LatestPublic(ctx, revRun); err != nil || record.KID != k2.KID {
				t.Fatalf("the record after the pass: %v, %s, want the disk snapshot's key %s", err, record.KID, k2.KID)
			}
		})
	}
}
