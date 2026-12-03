//go:build unix

package vm

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost"
	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/s3"
	"github.com/useteploy/teploy-sandbox/internal/server"
)

func TestR1CrossHostMemoryStopAndResumeSameClass(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	keepMemory(t, a)
	keepMemory(t, b)
	// Confirm hosts have distinct local host secrets while sharing hostClass.
	if a.driver.HostClass() == "" || a.driver.HostClass() != b.driver.HostClass() {
		t.Fatalf("expected matching non-empty hostClass: a=%q b=%q", a.driver.HostClass(), b.driver.HostClass())
	}

	created := a.startRun(t, []byte("r1-same-class-state"))
	a.stop(t, created.ID)
	stoppedA, err := a.manager.Get(created.ID)
	must(t, err)
	if stoppedA.Remote == nil || stoppedA.Remote.MemorySnapshot == "" {
		t.Fatalf("expected off-host memorySnapshot after stop on host-a: %+v", stoppedA.Remote)
	}

	// Resume on host-b (same class): must fetch & import off-host memory image
	// and restore from memory (not cold disk boot).
	resumedB, err := b.manager.Resume(bg, created.ID, 0)
	if err != nil {
		t.Fatalf("host-b resume: %v", err)
	}
	if resumedB.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("host-b resumedFrom = %q, want %q", resumedB.ResumedFrom, run.ResumedFromMemory)
	}
	if got := b.read(t, created.ID); !bytes.Equal(got, []byte("r1-same-class-state")) {
		t.Fatalf("host-b state = %q, want r1-same-class-state", got)
	}

	// Host-b's imported image must be cleaned up when the run is destroyed.
	must(t, b.manager.Destroy(bg, created.ID))
	if ids := b.imageIDs(); len(ids) != 0 {
		t.Fatalf("host-b leaked imported memory images after destroy: %v", ids)
	}
}

func TestR1CrossHostMemoryDifferentClassFallsBackToDiskWithoutFetching(t *testing.T) {
	bucket := offhosttest.NewMemory()
	var memGets atomic.Int32
	var memSnapID atomic.Value
	memSnapID.Store("")
	wrappedB := &getCountingObjects{
		Objects: bucket,
		onGet: func(key string) {
			if id, _ := memSnapID.Load().(string); id != "" && strings.Contains(key, "/snap/"+id+"/") {
				memGets.Add(1)
			}
		},
	}

	a := newHost(t, bucket, "host-a", nil)
	b := newHostObjs(t, bucket, wrappedB, "host-b", nil, nil)
	keepMemory(t, a)
	keepMemory(t, b)
	b.driver.images.class.id = "different-cpu-class-digest"

	created := a.startRun(t, []byte("r1-diff-class"))
	a.stop(t, created.ID)
	stoppedA, err := a.manager.Get(created.ID)
	must(t, err)
	if stoppedA.Remote == nil || stoppedA.Remote.MemorySnapshot == "" {
		t.Fatalf("expected off-host memorySnapshot: %+v", stoppedA.Remote)
	}
	memSnapID.Store(stoppedA.Remote.MemorySnapshot)

	resumedB, err := b.manager.Resume(bg, created.ID, 0)
	if err != nil {
		t.Fatalf("host-b resume: %v", err)
	}
	if resumedB.ResumedFrom != run.ResumedFromDisk {
		t.Fatalf("host-b resumedFrom = %q, want %q", resumedB.ResumedFrom, run.ResumedFromDisk)
	}
	if got := b.read(t, created.ID); !bytes.Equal(got, []byte("r1-diff-class")) {
		t.Fatalf("host-b state = %q, want r1-diff-class", got)
	}
	if n := memGets.Load(); n != 0 {
		t.Fatalf("host-b fetched %d memory snapshot objects despite hostClass mismatch", n)
	}
	must(t, b.manager.Destroy(bg, created.ID))
}

func TestR1CrossHostMemoryCorruptOrMissingFallsBackToDisk(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	keepMemory(t, a)
	keepMemory(t, b)

	created := a.startRun(t, []byte("r1-corrupt-fallback"))
	a.stop(t, created.ID)
	stoppedA, err := a.manager.Get(created.ID)
	must(t, err)
	memID := stoppedA.Remote.MemorySnapshot
	if memID == "" {
		t.Fatal("expected off-host memorySnapshot")
	}

	// Corrupt a chunk of the memory snapshot in S3.
	var corrupted int
	if err := bucket.Walk(bg, "", func(o s3.Object) error {
		if strings.Contains(o.Key, "/snap/"+memID+"/") && strings.HasSuffix(o.Key, "/00000000") {
			raw, err := bucket.Get(bg, o.Key, 1<<20)
			if err != nil {
				return err
			}
			raw[len(raw)-1] ^= 0xff
			corrupted++
			return bucket.Put(bg, o.Key, raw, s3.PutOptions{})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if corrupted == 0 {
		t.Fatal("did not find memory chunk to corrupt")
	}

	// Host-b must NOT fail resume; it must fall back cleanly to disk!
	resumedB, err := b.manager.Resume(bg, created.ID, 0)
	if err != nil {
		t.Fatalf("host-b resume with corrupt memory chunk should fall back to disk, got error: %v", err)
	}
	if resumedB.ResumedFrom != run.ResumedFromDisk {
		t.Fatalf("host-b resumedFrom = %q, want %q", resumedB.ResumedFrom, run.ResumedFromDisk)
	}
	if got := b.read(t, created.ID); !bytes.Equal(got, []byte("r1-corrupt-fallback")) {
		t.Fatalf("host-b state = %q, want r1-corrupt-fallback", got)
	}
	if ids := b.imageIDs(); len(ids) != 0 {
		t.Fatalf("host-b leaked image dataset after corrupt import: %v", ids)
	}
	must(t, b.manager.Destroy(bg, created.ID))
}

// A run stopped with its memory on host-a, in pushed key custody, resumes
// from that memory on host-b once Cloud supplies the stopped record's key;
// the supplied key is dropped from host-b afterwards, as for a disk-only
// resume.
func TestR1CrossHostMemoryPushedCustody(t *testing.T) {
	bucket := offhosttest.NewMemory()
	kms := newTrackedCloudKMS()
	a := newPushedHost(t, bucket, bucket, "host-a", nil, "")
	b := newPushedHost(t, bucket, bucket, "host-b", nil, "")
	keepMemory(t, a.remoteHost)
	keepMemory(t, b.remoteHost)
	allBases := mergeBlessed(a.blessed, b.blessed)
	a.blessed, b.blessed = allBases, allBases

	const tenant = "acme"
	runID := run.NewULID(time.Now())
	k1, _ := kms.mint(t, tenant, runID)

	created, err := a.manager.Create(bg, run.CreateRequest{
		ID:     runID,
		Image:  GoldenImage,
		Tenant: tenant,
		Keys:   &run.KeyBundle{Hold: &k1},
		Bases:  a.blessed,
	})
	must(t, err)
	a.write(t, created.ID, []byte("pushed-custody-memory"))
	a.stop(t, created.ID)

	stoppedA, err := a.manager.Get(created.ID)
	must(t, err)
	if stoppedA.Remote == nil || stoppedA.Remote.MemorySnapshot == "" {
		t.Fatalf("expected off-host memorySnapshot in pushed custody mode: %+v", stoppedA.Remote)
	}

	// Host-b resumes in pushed custody mode with fresh k2 + open k1 + expect.
	// Create wiped the raw bytes of the k1 it was given, so Cloud hands out
	// its own copy of k1, as it would on a 428.
	k2, _ := kms.mint(t, tenant, runID)
	open1 := kms.byKID[k1.KID]
	open1.Run = runID
	resumedB, err := b.manager.ResumeWith(bg, runID, run.ResumeRequest{
		Keys:  &run.KeyBundle{Hold: copyKey(k2), Open: []run.PushedKey{open1}},
		Bases: b.blessed,
		Expect: &run.RemoteExpect{
			Generation: stoppedA.Remote.Generation,
			Snapshot:   stoppedA.Remote.Snapshot,
			KID:        k1.KID,
		},
	})
	if err != nil {
		t.Fatalf("pushed custody cross-host resume: %v", err)
	}
	if resumedB.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("pushed custody resumedFrom = %q, want %q", resumedB.ResumedFrom, run.ResumedFromMemory)
	}
	if got := b.read(t, runID); !bytes.Equal(got, []byte("pushed-custody-memory")) {
		t.Fatalf("pushed custody state = %q, want pushed-custody-memory", got)
	}
	// Verify k1 (open key) was dropped from host-b's PushedKeySource after resume.
	if _, unwrapErr := b.source.Unwrap(tenant, runID, k1.Wrapped); !errors.Is(unwrapErr, offhost.ErrNeedKey) {
		t.Fatalf("host-b retained open key k1 after memory resume: %v", unwrapErr)
	}
	must(t, b.manager.Destroy(bg, runID))
}

func TestR1ExplicitMemoryCheckpointRateLimitAndCrossHostTakeover(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	keepMemory(t, a)
	keepMemory(t, b)

	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	a.manager.SetClock(func() time.Time { return clock })
	a.manager.MemoryCheckpointMin = 10 * time.Minute

	srvA := &server.Server{
		Manager:    a.manager,
		Token:      "test-token",
		Version:    "test",
		ServerName: "host-a",
		Driver:     "vm",
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tsA := httptest.NewServer(srvA.Handler())
	defer tsA.Close()

	doReq := func(ts *httptest.Server, method, path, body string) *http.Response {
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		must(t, err)
		req.Header.Set("Authorization", "Bearer test-token")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		return resp
	}

	// 1. GET /v1/capacity reports hostClass when --vm-memory-snapshots is on.
	capResp := doReq(tsA, "GET", "/v1/capacity", "")
	defer capResp.Body.Close()
	var capBody map[string]any
	must(t, json.NewDecoder(capResp.Body).Decode(&capBody))
	if got, _ := capBody["hostClass"].(string); got != a.driver.HostClass() || got == "" {
		t.Fatalf("GET /v1/capacity hostClass = %q, want %q", got, a.driver.HostClass())
	}

	// 2. Create run and write state; take explicit memory checkpoint via HTTP API.
	created := a.startRun(t, []byte("ckpt-mem-v1"))
	cpResp := doReq(tsA, "POST", "/v1/runs/"+created.ID+"/checkpoint", `{"memory":true}`)
	defer cpResp.Body.Close()
	if cpResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(cpResp.Body)
		t.Fatalf("POST /checkpoint {memory:true} status = %d: %s", cpResp.StatusCode, b)
	}
	var cpOut struct {
		Checkpoint run.CheckpointInfo `json:"checkpoint"`
	}
	must(t, json.NewDecoder(cpResp.Body).Decode(&cpOut))
	if !cpOut.Checkpoint.Memory || cpOut.Checkpoint.MemoryImage == "" || cpOut.Checkpoint.Snapshot == "" {
		t.Fatalf("unexpected memory checkpoint response: %+v", cpOut.Checkpoint)
	}

	// 3. Immediate second memory checkpoint within --vm-memory-checkpoint-min -> 429 Too Many Requests.
	cp2Resp := doReq(tsA, "POST", "/v1/runs/"+created.ID+"/checkpoint", `{"memory":true}`)
	defer cp2Resp.Body.Close()
	if cp2Resp.StatusCode != http.StatusTooManyRequests {
		b, _ := io.ReadAll(cp2Resp.Body)
		t.Fatalf("second memory checkpoint within rate limit: status = %d, want 429 (%s)", cp2Resp.StatusCode, b)
	}

	// 4. Advance clock past --vm-memory-checkpoint-min -> succeeds!
	clock = clock.Add(10*time.Minute + time.Second)
	a.write(t, created.ID, []byte("ckpt-mem-v2"))
	cp3Resp := doReq(tsA, "POST", "/v1/runs/"+created.ID+"/checkpoint", `{"memory":true}`)
	defer cp3Resp.Body.Close()
	if cp3Resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(cp3Resp.Body)
		t.Fatalf("memory checkpoint after rate limit window: status = %d (%s)", cp3Resp.StatusCode, b)
	}

	// 5. Simulate host-a loss -> host-b takes over the running run from its latest
	// explicit memory checkpoint and comes back via ResumedFromMemory!
	resumedB, err := b.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true})
	if err != nil {
		t.Fatalf("host-b takeover from explicit memory checkpoint: %v", err)
	}
	if resumedB.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("host-b takeover resumedFrom = %q, want %q", resumedB.ResumedFrom, run.ResumedFromMemory)
	}
	if got := b.read(t, created.ID); !bytes.Equal(got, []byte("ckpt-mem-v2")) {
		t.Fatalf("host-b takeover state = %q, want ckpt-mem-v2", got)
	}
	must(t, b.manager.Destroy(bg, created.ID))

	// 6. Flags-off identity: a VM daemon without --vm-memory-snapshots omits
	// hostClass from /v1/capacity and refuses {memory: true} with 400.
	noMemRig := newRig(t, nil)
	srvNoMem := &server.Server{
		Manager:    noMemRig.manager,
		Token:      "test-token",
		Version:    "test",
		ServerName: "no-mem",
		Driver:     "vm",
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tsNoMem := httptest.NewServer(srvNoMem.Handler())
	defer tsNoMem.Close()

	capOff := doReq(tsNoMem, "GET", "/v1/capacity", "")
	defer capOff.Body.Close()
	var capOffBody map[string]any
	must(t, json.NewDecoder(capOff.Body).Decode(&capOffBody))
	if _, exists := capOffBody["hostClass"]; exists {
		t.Fatalf("GET /v1/capacity included hostClass with --vm-memory-snapshots off: %+v", capOffBody)
	}
	rOff, err := noMemRig.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)
	cpOff := doReq(tsNoMem, "POST", "/v1/runs/"+rOff.ID+"/checkpoint", `{"memory":true}`)
	defer cpOff.Body.Close()
	if cpOff.StatusCode != http.StatusBadRequest {
		t.Fatalf("memory checkpoint with --vm-memory-snapshots off: status = %d, want 400", cpOff.StatusCode)
	}
	must(t, noMemRig.manager.Destroy(bg, rOff.ID))
}

type getCountingObjects struct {
	offhost.Objects
	onGet func(key string)
}

func (g *getCountingObjects) Get(ctx context.Context, key string, limit int64) ([]byte, error) {
	if g.onGet != nil {
		g.onGet(key)
	}
	return g.Objects.Get(ctx, key, limit)
}

func (g *getCountingObjects) GetWithETag(ctx context.Context, key string, limit int64) ([]byte, string, error) {
	if g.onGet != nil {
		g.onGet(key)
	}
	return g.Objects.GetWithETag(ctx, key, limit)
}

// An imported image is sealed as a saved one is. The VM restored from
// either runs as another user and reads the image through its jail's
// read-only bind, so the directory must be open to it. The fakes here
// never read a sealed image as the VM's user, which is how a directory
// only the sealed owner can enter would pass every other test and make
// each cross-host resume fall back to the disk on a host.
func TestR1AnImportedImageIsSealedAsASavedOne(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	keepMemory(t, a)
	keepMemory(t, b)

	created := a.startRun(t, []byte("r1-sealed-alike"))
	a.stop(t, created.ID)
	saved := memoryView(t, a.manager, created.ID).Image
	savedModes := imageModes(t, a, saved)
	if savedModes.dir != 0o755 {
		t.Fatalf("a saved image's directory has mode %04o, want 0755", savedModes.dir)
	}

	if _, err := b.manager.Resume(bg, created.ID, 0); err != nil {
		t.Fatalf("host-b resume: %v", err)
	}
	ids := b.imageIDs()
	if len(ids) != 1 {
		t.Fatalf("host-b keeps images %v, want the one it imported", ids)
	}
	imported := imageModes(t, b, ids[0])
	if imported.dir != 0o755 {
		t.Fatalf("the imported image's directory has mode %04o, want 0755 as a saved one's: the VM restored from it cannot enter it", imported.dir)
	}
	for _, name := range []string{imageConfigFile, imageStateFile, imageMemoryFile} {
		if imported.files[name] != 0o444 || imported.files[name] != savedModes.files[name] {
			t.Fatalf("the imported image's %s has mode %04o; a saved one's has %04o, want 0444", name, imported.files[name], savedModes.files[name])
		}
	}
	must(t, b.manager.Destroy(bg, created.ID))
}

// sealedModes is the mode of an image's directory and of each of its
// three files; imageModes reads them.
type sealedModes struct {
	dir   fs.FileMode
	files map[string]fs.FileMode
}

func imageModes(t *testing.T, h *remoteHost, id string) sealedModes {
	t.Helper()
	h.driver.images.mu.Lock()
	img := h.driver.images.known[id]
	h.driver.images.mu.Unlock()
	if img == nil {
		t.Fatalf("%s does not keep the image %s", h.name, id)
	}
	info, err := os.Lstat(img.dir)
	if err != nil {
		t.Fatal(err)
	}
	out := sealedModes{dir: info.Mode().Perm(), files: map[string]fs.FileMode{}}
	for _, name := range imageFiles {
		info, err := os.Lstat(filepath.Join(img.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		out.files[name] = info.Mode().Perm()
	}
	return out
}

// A run stopped with its memory on host-a, resumed, changed and stopped
// again on host-b comes back on host-a from host-b's memory: never from
// host-a's older image of it, which would undo what was done on host-b.
// (TestAMemoryImageIsNotResumedAfterTheRunMovedHosts is this with the
// two hosts of different classes, where nothing but the disk can be
// resumed.)
func TestR1ARunComesBackToItsFirstHostFromTheSecondHostsMemory(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	keepMemory(t, a)
	keepMemory(t, b)

	created := a.startRun(t, []byte("old"))
	a.stop(t, created.ID)
	older := memoryView(t, a.manager, created.ID).Image

	resumedB, err := b.manager.Resume(bg, created.ID, 0)
	must(t, err)
	if resumedB.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("host-b resumed from %q, want %q", resumedB.ResumedFrom, run.ResumedFromMemory)
	}
	b.write(t, created.ID, []byte("new"))
	stoppedB := b.stop(t, created.ID)
	if stoppedB.Remote == nil || stoppedB.Remote.MemorySnapshot == "" {
		t.Fatalf("host-b's stop uploaded no memory image: %+v", stoppedB.Remote)
	}

	resumedA, err := a.manager.Resume(bg, created.ID, 0)
	if err != nil {
		t.Fatalf("host-a resume: %v", err)
	}
	if resumedA.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("host-a resumed from %q, want %q (host-b's image, of the same class)", resumedA.ResumedFrom, run.ResumedFromMemory)
	}
	if got := a.read(t, created.ID); !bytes.Equal(got, []byte("new")) {
		t.Fatalf("host-a resumed %q: its older memory, not host-b's later stop (\"new\")", got)
	}
	if a.zfs.has(t, imageDataset(older)) {
		t.Fatalf("host-a still keeps its older image %s of a run that moved", older)
	}
	must(t, a.manager.Destroy(bg, created.ID))
}

// registryImageOf is a stopped run's memory image as the daemon's
// registry keeps it (the wrapped key included, which the API never
// shows), and the snapshot the run is stopped at, as the driver names it.
func registryImageOf(t *testing.T, stateDir, id string) (run.MemoryImage, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "runs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		Runs []struct {
			ID       string           `json:"id"`
			Image    string           `json:"image"`
			Snapshot string           `json:"snapshot"`
			Memory   *run.MemoryImage `json:"memory"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	for _, entry := range registry.Runs {
		if entry.ID == id && entry.Memory != nil && entry.Memory.ID != "" {
			if entry.Snapshot == "" {
				entry.Snapshot = entry.Image
			}
			if entry.Snapshot == "" {
				t.Fatalf("run %s is stopped at no snapshot in the registry", id)
			}
			return *entry.Memory, entry.Snapshot
		}
	}
	t.Fatalf("run %s names no memory image in the registry", id)
	return run.MemoryImage{}, ""
}

// ImportMemory refuses an image that is not the run's before it asks the
// pool for anything (another host class, another size, or one paired
// with another disk snapshot), and imports the run's own: what leaves
// a host is what can be built again from it.
func TestR1AnImportIsRefusedBeforeThePoolIsAsked(t *testing.T) {
	a := newHost(t, offhosttest.NewMemory(), "host-a", nil)
	keepMemory(t, a)

	created := a.startRun(t, []byte("r1-import-refused"))
	a.stop(t, created.ID)
	record, snapshot := registryImageOf(t, a.stateDir, created.ID)
	var stream bytes.Buffer
	if err := a.driver.ExportMemory(bg, created.ID, &record, &stream); err != nil {
		t.Fatalf("export: %v", err)
	}
	full := stream.Bytes()
	meta, _, err := readMemoryStreamHeader(bytes.NewReader(full))
	must(t, err)
	if meta.ImageID != record.ID || meta.Disk != record.Disk || meta.CPUs != record.CPUs || meta.MemoryMB != record.MemoryMB || meta.Class != record.Class {
		t.Fatalf("the stream's header is not the image's: %+v, image %+v", meta, record)
	}
	before := a.imageIDs()
	// The stream with its header changed and its body as it was.
	rehead := func(change func(*MemoryStreamMeta)) []byte {
		meta, rest, err := readMemoryStreamHeader(bytes.NewReader(full))
		must(t, err)
		body, err := io.ReadAll(rest)
		must(t, err)
		change(&meta)
		metaBytes, err := json.Marshal(meta)
		must(t, err)
		var out bytes.Buffer
		out.Write(memoryStreamMagic[:])
		_ = binary.Write(&out, binary.BigEndian, uint32(len(metaBytes)))
		out.Write(metaBytes)
		out.Write(body)
		return out.Bytes()
	}
	for name, tc := range map[string]struct {
		change func(*MemoryStreamMeta)
		want   string
	}{
		"another host class": {func(m *MemoryStreamMeta) { m.Class = "another-class" }, "another host class"},
		"another size":       {func(m *MemoryStreamMeta) { m.MemoryMB++ }, "memory image is for"},
		"another cpu count":  {func(m *MemoryStreamMeta) { m.CPUs++ }, "memory image is for"},
		"another disk":       {func(m *MemoryStreamMeta) { m.Disk = "another-disk" }, "pairs with disk guid"},
	} {
		_, err := a.driver.ImportMemory(bg, created.ID, snapshot, record.MemoryMB, record.CPUs, bytes.NewReader(rehead(tc.change)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: import returned %v, want an error saying %q", name, err, tc.want)
		}
		if ids := a.imageIDs(); !slices.Equal(ids, before) {
			t.Errorf("%s: the pool was asked for an image: %v, want %v", name, ids, before)
		}
	}

	// And with the pool below its reserve nothing is asked for either: the
	// room is checked after the image is held to the run, and before the pool.
	a.zfs.mu.Lock()
	room := a.zfs.available
	a.zfs.available = 1 << 30
	a.zfs.mu.Unlock()
	if _, err := a.driver.ImportMemory(bg, created.ID, snapshot, record.MemoryMB, record.CPUs, bytes.NewReader(full)); err == nil || !strings.Contains(err.Error(), "below its reserve") {
		t.Fatalf("with the pool below its reserve the import answered %v", err)
	}
	if ids := a.imageIDs(); !slices.Equal(ids, before) {
		t.Fatalf("with the pool below its reserve the pool was asked for an image: %v, want %v", ids, before)
	}
	a.zfs.mu.Lock()
	a.zfs.available = room
	a.zfs.mu.Unlock()

	imported, err := a.driver.ImportMemory(bg, created.ID, snapshot, record.MemoryMB, record.CPUs, bytes.NewReader(full))
	must(t, err)
	if imported.ID == record.ID || imported.Disk != record.Disk || imported.Class != record.Class || imported.Key == "" {
		t.Fatalf("the imported image is not this host's own of the same memory: %+v", imported)
	}
	if mode := imageModes(t, a, imported.ID).dir; mode != 0o755 {
		t.Fatalf("the imported image's directory has mode %04o, want 0755", mode)
	}
	if err := a.driver.ReleaseMemory(bg, imported); err != nil {
		t.Fatalf("release the imported image: %v", err)
	}
	if ids := a.imageIDs(); !slices.Equal(ids, before) {
		t.Fatalf("images after the import was released: %v, want %v", ids, before)
	}
	must(t, a.manager.Destroy(bg, created.ID))
}

// A record is believed about memory only as its sealed payload agrees.
// Its public section names a memory image so that collection needs no
// tenant key; what a resume is to fetch is the sealed payload's. A
// record whose public section names an image its sealed payload does
// not, or names another, is taken as naming none: nothing of the memory
// is fetched, and the run boots from its disk.
func TestR1ARecordIsBelievedAboutMemoryAsItsSealedPayloadAgrees(t *testing.T) {
	for name, disagree := range map[string]func(sealed map[string]any){
		"the sealed payload names none": func(sealed map[string]any) { delete(sealed, "remoteMemory") },
		"the sealed payload names another": func(sealed map[string]any) {
			// Another image's ID, of the shape a memory image's has.
			sealed["remoteMemory"].(map[string]any)["id"] = "01j" + strings.Repeat("z", 21) + "01"
		},
		"the sealed payload pins no stream hash": func(sealed map[string]any) {
			delete(sealed["remoteMemory"].(map[string]any), "streamSha256")
		},
	} {
		t.Run(name, func(t *testing.T) {
			bucket := offhosttest.NewMemory()
			a := newHost(t, bucket, "host-a", nil)
			var memID atomic.Value
			memID.Store("")
			var memGets atomic.Int32
			watched := &getCountingObjects{Objects: bucket, onGet: func(key string) {
				if id, _ := memID.Load().(string); id != "" && strings.Contains(key, "/snap/"+id+"/") {
					memGets.Add(1)
				}
			}}
			b := newHostObjs(t, bucket, watched, "host-b", nil, nil)
			keepMemory(t, a)
			keepMemory(t, b)

			created := a.startRun(t, []byte("r1-record-disagrees"))
			a.stop(t, created.ID)
			stopped := a.get(t, created.ID)
			if stopped.Remote == nil || stopped.Remote.MemorySnapshot == "" {
				t.Fatalf("the stop uploaded no memory image: %+v", stopped.Remote)
			}
			memID.Store(stopped.Remote.MemorySnapshot)

			// The same stop, written again by host-a with the two sections made to disagree.
			latest, err := a.service.Latest(bg, created.ID)
			must(t, err)
			var sealed map[string]any
			must(t, json.Unmarshal(latest.Payload, &sealed))
			if _, named := sealed["remoteMemory"]; !named {
				t.Fatalf("the sealed payload names no memory image:\n%s", latest.Payload)
			}
			disagree(sealed)
			payload, err := json.Marshal(sealed)
			must(t, err)
			_, err = a.service.Advance(bg, run.RemoteRecord{
				Run: created.ID, Generation: latest.Generation + 1, State: latest.State,
				Snapshot: latest.Snapshot, MemorySnapshot: latest.MemorySnapshot,
				Payload: payload, Key: latest.Key, Tenant: latest.Tenant,
			})
			must(t, err)

			b.sync(t)
			adopted := b.get(t, created.ID)
			if adopted.Remote == nil || adopted.Remote.Generation != latest.Generation+1 || adopted.Remote.MemorySnapshot != "" {
				t.Fatalf("host-b's view of the record: %+v; a record whose sections disagree was taken to name a memory image", adopted.Remote)
			}
			resumed, err := b.manager.Resume(bg, created.ID, 0)
			must(t, err)
			if resumed.ResumedFrom != run.ResumedFromDisk {
				t.Fatalf("host-b resumed from %q, want %q", resumed.ResumedFrom, run.ResumedFromDisk)
			}
			if got := b.read(t, created.ID); !bytes.Equal(got, []byte("r1-record-disagrees")) {
				t.Fatalf("host-b's bytes: %q", got)
			}
			if n := memGets.Load(); n != 0 {
				t.Fatalf("host-b fetched %d objects of a memory image a record's public section alone named", n)
			}
			must(t, b.manager.Destroy(bg, created.ID))
		})
	}
}

// memorySpy is a daemon's off-host service with its memory half watched:
// what it is asked to download, and what its uploads answered.
type memorySpy struct {
	*offhost.Service
	asked    []run.DownloadMemoryRequest
	uploaded []run.UploadMemoryResult
}

func (s *memorySpy) DownloadMemory(ctx context.Context, req run.DownloadMemoryRequest, dst io.Writer) error {
	s.asked = append(s.asked, req)
	return s.Service.DownloadMemory(ctx, req, dst)
}

func (s *memorySpy) UploadMemory(ctx context.Context, req run.UploadMemoryRequest, stream io.Reader) (run.UploadMemoryResult, error) {
	res, err := s.Service.UploadMemory(ctx, req, stream)
	if err == nil {
		s.uploaded = append(s.uploaded, res)
	}
	return res, err
}

// A resume fetches a memory image as its record pins it: under the key
// the record leads the resume to expect, and as the stream whose hash the
// record's sealed payload carries. That hash is the one the upload
// answered with, from the manifest's sealed section. (The adversarial
// tests call the download directly; this is the path a resume takes.)
func TestAResumeFetchesMemoryAsItsRecordPinsIt(t *testing.T) {
	bucket := offhosttest.NewMemory()
	kms := newTrackedCloudKMS()
	a := newPushedHost(t, bucket, bucket, "host-a", nil, "")
	b := newPushedHost(t, bucket, bucket, "host-b", nil, "")
	keepMemory(t, a.remoteHost)
	keepMemory(t, b.remoteHost)
	allBases := mergeBlessed(a.blessed, b.blessed)
	a.blessed, b.blessed = allBases, allBases

	const tenant = "acme"
	runID := run.NewULID(time.Now())
	k1, _ := kms.mint(t, tenant, runID)
	uploaded := &memorySpy{Service: a.service}
	a.manager.OffHost = uploaded
	created, err := a.manager.Create(bg, run.CreateRequest{
		ID: runID, Image: GoldenImage, Tenant: tenant,
		Keys: &run.KeyBundle{Hold: copyKey(k1)}, Bases: a.blessed,
	})
	must(t, err)
	a.write(t, created.ID, []byte("pinned-fetch"))
	a.stop(t, created.ID)
	stopped := a.get(t, created.ID)
	if stopped.Remote == nil || stopped.Remote.MemorySnapshot == "" || len(uploaded.uploaded) != 1 || uploaded.uploaded[0].StreamSHA256 == "" {
		t.Fatalf("the stop: remote %+v, uploads %+v", stopped.Remote, uploaded.uploaded)
	}
	image, pin := stopped.Remote.MemorySnapshot, uploaded.uploaded[0].StreamSHA256

	// The record's sealed payload carries that hash.
	latest, err := a.service.Latest(bg, runID)
	must(t, err)
	var sealed struct {
		RemoteMemory *run.RemoteMemoryMeta `json:"remoteMemory"`
	}
	must(t, json.Unmarshal(latest.Payload, &sealed))
	if sealed.RemoteMemory == nil || sealed.RemoteMemory.ID != image || sealed.RemoteMemory.StreamSHA256 != pin {
		t.Fatalf("the record's sealed payload names %+v, want the image %s with the pinned stream %s", sealed.RemoteMemory, image, pin)
	}

	fetched := &memorySpy{Service: b.service}
	b.manager.OffHost = fetched
	k2, _ := kms.mint(t, tenant, runID)
	open1 := kms.byKID[k1.KID]
	open1.Run = runID
	resumed, err := b.manager.ResumeWith(bg, runID, run.ResumeRequest{
		Keys:  &run.KeyBundle{Hold: copyKey(k2), Open: []run.PushedKey{open1}},
		Bases: b.blessed,
		Expect: &run.RemoteExpect{
			Generation: stopped.Remote.Generation,
			Snapshot:   stopped.Remote.Snapshot,
			KID:        k1.KID,
		},
	})
	must(t, err)
	if resumed.ResumedFrom != run.ResumedFromMemory || len(fetched.asked) != 1 {
		t.Fatalf("resumed from %q after %d downloads", resumed.ResumedFrom, len(fetched.asked))
	}
	if got := fetched.asked[0]; got.ID != image || got.Run != runID || got.ExpectKID != k1.KID || got.ExpectStreamSHA256 != pin {
		t.Fatalf("the resume asked for the memory image as %+v, want the record's key %s and its pinned stream %s", got, k1.KID, pin)
	}
	must(t, b.manager.Destroy(bg, runID))
}

// A key pushed to a running run rewrites the running record. The memory
// image the record names stays named: it was dropped there, so collection
// took the checkpoint's image for unreferenced, and a takeover after that
// came back from the disk.
func TestAKeyPushToARunningRunKeepsItsMemoryCheckpoint(t *testing.T) {
	bucket := offhosttest.NewMemory()
	kms := newTrackedCloudKMS()
	a := newPushedHost(t, bucket, bucket, "host-a", nil, "")
	keepMemory(t, a.remoteHost)

	const tenant = "acme"
	runID := run.NewULID(time.Now())
	k1, _ := kms.mint(t, tenant, runID)
	created, err := a.manager.Create(bg, run.CreateRequest{
		ID: runID, Image: GoldenImage, Tenant: tenant,
		Keys: &run.KeyBundle{Hold: copyKey(k1)}, Bases: a.blessed,
	})
	must(t, err)
	a.write(t, created.ID, []byte("state-at-the-memory-checkpoint"))
	info, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true})
	if err != nil {
		t.Fatalf("memory checkpoint: %v", err)
	}
	before, _, err := a.store.LatestPublic(bg, runID)
	must(t, err)
	if before.MemorySnapshot == "" || before.MemorySnapshot != info.MemoryImage {
		t.Fatalf("the checkpoint's record names memory %q, the checkpoint %q", before.MemorySnapshot, info.MemoryImage)
	}

	k2, _ := kms.mint(t, tenant, runID)
	if _, err := a.manager.PushRunKeys(bg, runID, run.PushKeysRequest{Mode: "rotate", Hold: copyKey(k2)}); err != nil {
		t.Fatalf("key push to the running run: %v", err)
	}
	after, _, err := a.store.LatestPublic(bg, runID)
	must(t, err)
	if after.KID != k2.KID || after.Snapshot != before.Snapshot || after.MemorySnapshot != before.MemorySnapshot {
		t.Fatalf("the record after the key push: %+v; before it: %+v", after, before)
	}
	// And collection leaves both of the checkpoint's snapshots.
	for range 2 {
		if _, err := a.store.Collect(bg, 0); err != nil {
			t.Fatalf("collect: %v", err)
		}
	}
	for name, id := range map[string]string{"disk snapshot": before.Snapshot, "memory image": info.MemoryImage} {
		there, err := a.store.HasSnapshot(bg, id)
		must(t, err)
		if !there {
			t.Fatalf("after the key push and a collection the checkpoint's %s is gone from the bucket", name)
		}
	}
	must(t, a.manager.Destroy(bg, runID))
}

// After a key is pushed to a running run that has a memory checkpoint,
// the record is under the new key and the checkpoint's disk and image
// under the old one. A takeover is led by the record's snapshot pin: it
// asks for the image under the pin's key, and comes back from memory.
func TestATakeoverAfterAKeyPushComesBackFromMemory(t *testing.T) {
	bucket := offhosttest.NewMemory()
	kms := newTrackedCloudKMS()
	a := newPushedHost(t, bucket, bucket, "host-a", nil, "")
	b := newPushedHost(t, bucket, bucket, "host-b", nil, "")
	keepMemory(t, a.remoteHost)
	keepMemory(t, b.remoteHost)
	allBases := mergeBlessed(a.blessed, b.blessed)
	a.blessed, b.blessed = allBases, allBases

	const tenant = "acme"
	runID := run.NewULID(time.Now())
	k1, _ := kms.mint(t, tenant, runID)
	created, err := a.manager.Create(bg, run.CreateRequest{
		ID: runID, Image: GoldenImage, Tenant: tenant,
		Keys: &run.KeyBundle{Hold: copyKey(k1)}, Bases: a.blessed,
	})
	must(t, err)
	a.write(t, created.ID, []byte("state-at-the-memory-checkpoint"))
	info, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true})
	must(t, err)

	k2, _ := kms.mint(t, tenant, runID)
	if _, err := a.manager.PushRunKeys(bg, created.ID, run.PushKeysRequest{Mode: "rotate", Hold: copyKey(k2)}); err != nil {
		t.Fatalf("key push: %v", err)
	}
	after, _, err := a.store.LatestPublic(bg, runID)
	must(t, err)
	if after.KID != k2.KID || after.MemorySnapshot != info.MemoryImage {
		t.Fatalf("after the push: %+v", after)
	}
	for range 2 {
		if _, err := a.store.Collect(bg, 0); err != nil {
			t.Fatalf("collect: %v", err)
		}
	}

	fetched := &memorySpy{Service: b.service}
	b.manager.OffHost = fetched
	k3, _ := kms.mint(t, tenant, runID)
	open1, open2 := kms.byKID[k1.KID], kms.byKID[k2.KID]
	open1.Run, open2.Run = runID, runID
	taken, err := b.manager.ResumeWith(bg, runID, run.ResumeRequest{
		Takeover: true,
		Keys:     &run.KeyBundle{Hold: copyKey(k3), Open: []run.PushedKey{open2, open1}},
		Bases:    b.blessed,
		Expect:   &run.RemoteExpect{Generation: after.Generation, Snapshot: after.Snapshot, KID: k2.KID},
	})
	if err != nil {
		t.Fatalf("takeover after the key push: %v", err)
	}
	if taken.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("a takeover after a key push came back from %q", taken.ResumedFrom)
	}
	if len(fetched.asked) != 1 || fetched.asked[0].ExpectKID != k1.KID || fetched.asked[0].ExpectStreamSHA256 == "" {
		t.Fatalf("the image was asked for as %+v, want the snapshot pin's key %s and a stream pin", fetched.asked, k1.KID)
	}
	must(t, b.manager.Destroy(bg, runID))
}

// A stop re-keyed keeps the run resumable under the key its record names,
// and under the old key no longer: whether the image was asked for by
// itself (the disk and the record move with it) or the disk was, with an
// image that cannot be used (the image is left, and the resume boots
// from the disk).
func TestAStopStaysResumableUnderItsRecordsKeyAfterARekey(t *testing.T) {
	for name, damaged := range map[string]bool{"the image re-keyed alone": false, "the disk re-keyed with a damaged image": true} {
		t.Run(name, func(t *testing.T) {
			bucket := offhosttest.NewMemory()
			kms := newTrackedCloudKMS()
			a := newPushedHost(t, bucket, bucket, "host-a", nil, "")
			keepMemory(t, a.remoteHost)
			const tenant = "acme"
			runID := run.NewULID(time.Now())
			k1, _ := kms.mint(t, tenant, runID)
			created, err := a.manager.Create(bg, run.CreateRequest{
				ID: runID, Image: GoldenImage, Tenant: tenant,
				Keys: &run.KeyBundle{Hold: copyKey(k1)}, Bases: a.blessed,
			})
			must(t, err)
			a.write(t, created.ID, []byte("after-the-rekey"))
			a.stop(t, created.ID)
			stopped := a.get(t, created.ID)
			if stopped.Remote == nil || stopped.Remote.MemorySnapshot == "" {
				t.Fatalf("the stop: %+v", stopped.Remote)
			}
			disk, image := stopped.Remote.Snapshot, stopped.Remote.MemorySnapshot
			asked := image
			if damaged {
				asked = disk
				prefix := "fleet/v1/snap/" + image + "/"
				var chunk string
				must(t, bucket.Walk(bg, prefix, func(o s3.Object) error {
					if rest := strings.TrimPrefix(o.Key, prefix); strings.Count(rest, "/") == 1 && !strings.HasPrefix(rest, "pin/") && chunk == "" {
						chunk = o.Key
					}
					return nil
				}))
				if chunk == "" {
					t.Fatal("no chunk of the image found")
				}
				must(t, bucket.Delete(bg, chunk))
			}
			k2, _ := kms.mint(t, tenant, runID)
			open1 := kms.byKID[k1.KID]
			open1.Run = runID
			if _, err := a.manager.RekeySnapshot(bg, asked, run.RekeySnapshotRequest{
				Tenant: tenant, Keys: &run.KeyBundle{Hold: copyKey(k2), Open: []run.PushedKey{open1}},
			}); err != nil {
				t.Fatalf("re-key of %s: %v", asked, err)
			}
			record, _, err := a.store.LatestPublic(bg, runID)
			must(t, err)
			if record.KID != k2.KID || record.Generation != stopped.Remote.Generation+1 {
				t.Fatalf("the record after the re-key: %+v", record)
			}
			want := run.ResumedFromMemory
			if damaged {
				want = run.ResumedFromDisk
			}
			h := newPushedHost(t, bucket, bucket, "host-b", nil, "")
			keepMemory(t, h.remoteHost)
			h.blessed = mergeBlessed(a.blessed, h.blessed)
			k3, _ := kms.mint(t, tenant, runID)
			o1, o2 := kms.byKID[k1.KID], kms.byKID[k2.KID]
			o1.Run, o2.Run = runID, runID
			resumed, err := h.manager.ResumeWith(bg, runID, run.ResumeRequest{
				Keys:   &run.KeyBundle{Hold: copyKey(k3), Open: []run.PushedKey{o2, o1}},
				Bases:  h.blessed,
				Expect: &run.RemoteExpect{Generation: record.Generation, Snapshot: record.Snapshot, KID: k2.KID},
			})
			if err != nil || resumed.ResumedFrom != want {
				t.Fatalf("under the record's key: %v (resumed from %q, want %q)", err, resumedFromOf(resumed), want)
			}
			if got := h.read(t, created.ID); !bytes.Equal(got, []byte("after-the-rekey")) {
				t.Fatalf("the resumed run holds %q", got)
			}
			must(t, h.manager.Destroy(bg, runID))
		})
	}
}

func resumedFromOf(r *run.Run) string {
	if r == nil {
		return ""
	}
	return r.ResumedFrom
}
