//go:build unix

package vm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
