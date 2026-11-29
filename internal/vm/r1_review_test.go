//go:build unix

package vm

// Tests of the review of the data path (reviewer A of PR #30). Each is a
// reproduction the reviewer wrote, kept in the repository's words: each
// failed before its fix.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost"
	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/s3"
)

// heldManifestPut holds the n-th write of a snapshot's manifest, once
// armed, until release: says when it is reached.
type heldManifestPut struct {
	mu      sync.Mutex
	armed   bool
	skip    int
	reached chan struct{}
	release chan struct{}
	once    sync.Once
}

func holdManifestPut(bucket *offhosttest.Memory, skip int) *heldManifestPut {
	h := &heldManifestPut{skip: skip, reached: make(chan struct{}), release: make(chan struct{})}
	bucket.SetFail(func(op, key string) error {
		if op != "put" || !strings.Contains(key, "/snap/") || !strings.HasSuffix(key, "/manifest") {
			return nil
		}
		h.mu.Lock()
		if !h.armed {
			h.mu.Unlock()
			return nil
		}
		if h.skip > 0 {
			h.skip--
			h.mu.Unlock()
			return nil
		}
		h.armed = false
		h.mu.Unlock()
		h.once.Do(func() { close(h.reached) })
		<-h.release
		return nil
	})
	return h
}

func (h *heldManifestPut) arm() { h.mu.Lock(); h.armed = true; h.mu.Unlock() }

// A checkpoint whose upload is still going when its run is stopped and
// resumed on the same host must not then write its record. The record
// would name the checkpoint's disk and memory, from before the stop, over
// the stop's own, and a takeover would come back to older data. The
// explicit memory checkpoint, and the disk-only one (the periodic
// checkpointer's code).
func TestACheckpointTakenBeforeAStopWritesNoRecordOverIt(t *testing.T) {
	for name, memory := range map[string]bool{"a memory checkpoint": true, "a disk-only checkpoint": false} {
		t.Run(name, func(t *testing.T) {
			bucket := offhosttest.NewMemory()
			a := newHost(t, bucket, "host-a", nil)
			b := newHost(t, bucket, "host-b", nil)
			if memory {
				keepMemory(t, a)
				keepMemory(t, b)
			}
			a.manager.Transfers = 8

			created := a.startRun(t, []byte("v1-at-checkpoint"))
			// A first disk-only checkpoint, so the base image is up already.
			if memory {
				if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{}); err != nil {
					t.Fatalf("disk checkpoint: %v", err)
				}
			} else if _, _, err := a.manager.CheckpointRun(bg, created.ID); err != nil {
				t.Fatalf("disk checkpoint: %v", err)
			}
			// (Other bytes than it started with: the periodic checkpointer
			// skips a disk that has not been written since.)
			a.write(t, created.ID, []byte("v1-at-checkpoint!"))

			// The checkpoint under test: the manifest of its memory image
			// (or, disk-only, of its disk snapshot) is held once written.
			held := holdManifestPut(bucket, 0)
			if memory {
				held.skip = 1
			}
			held.arm()
			type answer struct {
				err error
			}
			done := make(chan answer, 1)
			go func() {
				if memory {
					_, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true})
					done <- answer{err}
					return
				}
				_, _, err := a.manager.CheckpointRun(bg, created.ID)
				done <- answer{err}
			}()
			select {
			case <-held.reached:
			case got := <-done:
				t.Fatalf("the checkpoint ended before the held manifest was written: %v", got.err)
			case <-time.After(20 * time.Second):
				t.Fatal("the held manifest was never written")
			}

			// While the upload stands, the run is written, stopped and
			// resumed on the same host, under the same name.
			a.write(t, created.ID, []byte("v2-at-stop"))
			stopped := a.stop(t, created.ID)
			stopSnapshot := stopped.Remote.Snapshot
			if _, err := a.manager.Resume(bg, created.ID, 0); err != nil {
				t.Fatalf("resume: %v", err)
			}
			before, err := a.service.Latest(bg, created.ID)
			must(t, err)
			if before.SnapshotID != stopSnapshot {
				t.Fatalf("after the resume the record names %s, want the stop's %s", before.SnapshotID, stopSnapshot)
			}

			close(held.release)
			got := <-done
			after, err := a.service.Latest(bg, created.ID)
			must(t, err)
			if after.SnapshotID != stopSnapshot {
				t.Fatalf("the held checkpoint (%v) moved the record to %s, memory %q: a checkpoint from before the stop, over the stop's %s",
					got.err, after.SnapshotID, after.MemorySnapshot, stopSnapshot)
			}

			// Host a is lost. The takeover comes back to what the stop made
			// durable.
			resumed, err := b.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true})
			if err != nil {
				t.Fatalf("takeover: %v", err)
			}
			if read := b.read(t, created.ID); !bytes.Equal(read, []byte("v2-at-stop")) {
				t.Fatalf("the takeover came back (%s) with %q, want what the stop made durable", resumed.ResumedFrom, read)
			}
			must(t, b.manager.Destroy(bg, created.ID))
		})
	}
}

// deadlineObjects is a bucket whose client honours a request's deadline,
// as an HTTP client does and the in-memory bucket does not. hang, when
// set, says which writes never answer.
type deadlineObjects struct {
	offhost.Objects
	mu   sync.Mutex
	hang func(key string) bool
}

func (d *deadlineObjects) setHang(hang func(key string) bool) {
	d.mu.Lock()
	d.hang = hang
	d.mu.Unlock()
}

func (d *deadlineObjects) Put(ctx context.Context, key string, body []byte, opts s3.PutOptions) error {
	d.mu.Lock()
	hang := d.hang
	d.mu.Unlock()
	if hang != nil && hang(key) {
		<-ctx.Done()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return d.Objects.Put(ctx, key, body, opts)
}

func (d *deadlineObjects) Get(ctx context.Context, key string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d.Objects.Get(ctx, key, limit)
}

func (d *deadlineObjects) GetWithETag(ctx context.Context, key string, limit int64) ([]byte, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	return d.Objects.GetWithETag(ctx, key, limit)
}

func (d *deadlineObjects) Head(ctx context.Context, key string) (s3.Object, error) {
	if err := ctx.Err(); err != nil {
		return s3.Object{}, err
	}
	return d.Objects.Head(ctx, key)
}

// "A memory upload that fails is logged and the stop stands, without
// memory." One that fails by running out of time took the publish's one
// deadline with it: the record was then not written, and the stop was not
// durable at all although its disk snapshot was in the bucket, and every
// retry uploaded the image again under the same deadline.
func TestASlowMemoryUploadCostsAStopItsMemoryNotItsDurability(t *testing.T) {
	bucket := offhosttest.NewMemory()
	objects := &deadlineObjects{Objects: bucket}
	a := newHostObjs(t, bucket, objects, "host-a", nil, nil)
	keepMemory(t, a)
	a.manager.PublishTimeout = 2 * time.Second

	created := a.startRun(t, []byte("state"))
	// The fake pool names its images 000…01, 000…02: only the memory
	// image's objects are under such a name. Its upload never answers.
	objects.setHang(func(key string) bool { return strings.Contains(key, "/snap/0000000000") })
	began := time.Now()
	stopped, err := a.manager.Stop(bg, created.ID)
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if stopped.Remote == nil || stopped.Remote.State != run.RemoteDurable {
		t.Fatalf("the stop is not durable after its memory upload ran out of time: %+v", stopped.Remote)
	}
	if stopped.Remote.MemorySnapshot != "" {
		t.Fatalf("the stop claims a memory image whose upload never answered: %+v", stopped.Remote)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("the stop waited %s on an upload that was to take a quarter of its 2 s deadline", took)
	}
	// What stands in the bucket is the stop, without memory.
	latest, err := a.service.Latest(bg, created.ID)
	must(t, err)
	if latest.State != run.RecordStopped || latest.MemorySnapshot != "" || latest.SnapshotID != stopped.Remote.Snapshot {
		t.Fatalf("the record: %+v", latest)
	}
	// With the image's upload answering again, a resume from this host
	// uses its own image, as any same-host resume does.
	objects.setHang(nil)
	must(t, a.manager.Destroy(bg, created.ID))
}

// A memory checkpoint that fails after it paused the guest does not lock
// the run's next attempt out for the whole window: one is allowed again
// after a tenth of it, and still not at once.
func TestAFailedMemoryCheckpointCanBeTriedAgainSooner(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	keepMemory(t, a)
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	a.manager.SetClock(func() time.Time { return clock })
	a.manager.MemoryCheckpointMin = 10 * time.Minute
	created := a.startRun(t, []byte("state"))

	// Storage refuses the memory image (the fake pool names its first
	// image 000…01): the checkpoint pauses the guest, then fails.
	bucket.SetFail(func(op, key string) error {
		if op == "put" && strings.Contains(key, "/snap/0000000000") {
			return errors.New("storage refused the memory image")
		}
		return nil
	})
	if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); err == nil || errors.Is(err, run.ErrTooManyRequests) {
		t.Fatalf("the checkpoint with storage refusing the image: %v", err)
	}
	// At once it is still refused: the guest was paused once for nothing.
	if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); !errors.Is(err, run.ErrTooManyRequests) {
		t.Fatalf("at once after a failed checkpoint: %v, want %v", err, run.ErrTooManyRequests)
	}

	// A minute: a tenth of the ten-minute window.
	clock = clock.Add(61 * time.Second)
	bucket.SetFail(nil)
	info, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true})
	if err != nil {
		t.Fatalf("a minute after a failed checkpoint, of a ten-minute window: %v", err)
	}
	if info == nil || !info.Memory {
		t.Fatalf("the checkpoint: %+v", info)
	}
	// And a success charges the whole window again.
	clock = clock.Add(30 * time.Second)
	if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); !errors.Is(err, run.ErrTooManyRequests) {
		t.Fatalf("half a minute after a successful checkpoint: %v, want %v", err, run.ErrTooManyRequests)
	}
	must(t, a.manager.Destroy(bg, created.ID))
}

// lostRecordReply is a bucket that stores a run's record and then loses
// the reply, once.
type lostRecordReply struct {
	offhost.Objects
	mu   sync.Mutex
	lose bool
}

func (o *lostRecordReply) Put(ctx context.Context, key string, body []byte, opts s3.PutOptions) error {
	if err := o.Objects.Put(ctx, key, body, opts); err != nil {
		return err
	}
	o.mu.Lock()
	lose := o.lose && strings.Contains(key, "/run/")
	if lose {
		o.lose = false
	}
	o.mu.Unlock()
	if lose {
		return errors.New("the reply was lost")
	}
	return nil
}

// A stop's record that already stands in remote storage (this daemon's
// write whose answer was lost, or another daemon's of the same stop) is
// the stop's. The registry then says of its memory what that record says,
// and not what this attempt uploaded beside it: an image the record does
// not name would be collected under it.
func TestAStopWhoseRecordAlreadyStandsTakesItsWordForTheMemory(t *testing.T) {
	bucket := offhosttest.NewMemory()
	objects := &lostRecordReply{Objects: bucket, lose: true}
	a := newHostObjs(t, bucket, objects, "host-a", nil, nil)
	keepMemory(t, a)
	created := a.startRun(t, []byte("state"))

	// The first attempt: the memory image's upload fails, and the record
	// written without it lands, its answer lost.
	bucket.SetFail(func(op, key string) error {
		if op == "put" && strings.Contains(key, "/snap/0000000000") {
			return errors.New("storage refused the memory image")
		}
		return nil
	})
	stopped, err := a.manager.Stop(bg, created.ID)
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if stopped.Remote == nil || stopped.Remote.State != run.RemoteFailed || !strings.Contains(stopped.Remote.Error, "reply was lost") {
		t.Fatalf("the first attempt was to lose its record's answer: %+v", stopped.Remote)
	}

	// The retry uploads the image whole. The record it finds standing
	// names none, and it is that record's word the registry takes.
	bucket.SetFail(nil)
	a.manager.Maintain(bg)
	got := a.get(t, created.ID)
	if got.Remote == nil || got.Remote.State != run.RemoteDurable {
		t.Fatalf("the retry: %+v", got.Remote)
	}
	latest, err := a.service.Latest(bg, created.ID)
	must(t, err)
	if latest.MemorySnapshot != "" || got.Remote.MemorySnapshot != latest.MemorySnapshot {
		t.Fatalf("the registry names the memory image %q; the record that stands names %q", got.Remote.MemorySnapshot, latest.MemorySnapshot)
	}
	// One record, written once.
	if listed, err := bucket.ListAll(bg, "fleet/v1/run/"+created.ID+"/"); err != nil || len(listed) != 1 {
		t.Fatalf("the run's records in the bucket: %d (%v), want the one", len(listed), err)
	}
	must(t, a.manager.Destroy(bg, created.ID))
}

// registryEntry is a run's entry in the daemon's registry file.
func registryEntry(t *testing.T, stateDir, id string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "runs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		Runs []map[string]any `json:"runs"`
	}
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	for _, entry := range registry.Runs {
		if entry["id"] == id {
			return entry
		}
	}
	t.Fatalf("run %s is not in the registry", id)
	return nil
}

// A stop drops the registry's word of the memory image an earlier
// checkpoint left: the stop's record names the stop's own image, or none.
// (Seen with storage refusing the stop's own upload, so that nothing
// newer replaces the checkpoint's word.)
func TestAStopDropsTheWordOfAnEarlierMemoryImage(t *testing.T) {
	a := newHost(t, offhosttest.NewMemory(), "host-a", nil)
	keepMemory(t, a)
	created := a.startRun(t, []byte("state"))
	if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); err != nil {
		t.Fatalf("memory checkpoint: %v", err)
	}
	latest, err := a.service.Latest(bg, created.ID)
	must(t, err)
	if latest.MemorySnapshot == "" {
		t.Fatalf("the memory checkpoint's record names no image: %+v", latest)
	}
	// Storage refuses the stop's own upload.
	bucket := a.bucket
	bucket.SetFail(func(op, key string) error { return errors.New("storage is down") })
	defer bucket.SetFail(nil)
	if _, err := a.manager.Stop(bg, created.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if _, has := registryEntry(t, a.stateDir, created.ID)["remoteMemory"]; has {
		t.Fatal("after the stop the registry still names the earlier checkpoint's memory image")
	}
}

// The memory image a checkpoint keeps on the host goes when it is of no
// more use: at a stop (the stop saves its own), at a destroy, and at the
// next memory checkpoint.
func TestACheckpointsLocalImageGoesWhenItIsOfNoMoreUse(t *testing.T) {
	for name, act := range map[string]func(t *testing.T, a *remoteHost, id string) int{
		"at a stop": func(t *testing.T, a *remoteHost, id string) int {
			a.stop(t, id)
			return 1
		},
		"at a destroy": func(t *testing.T, a *remoteHost, id string) int {
			must(t, a.manager.Destroy(bg, id))
			return 0
		},
		"at the next memory checkpoint": func(t *testing.T, a *remoteHost, id string) int {
			later := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC).Add(11 * time.Minute)
			a.manager.SetClock(func() time.Time { return later })
			if _, err := a.manager.CheckpointExplicit(bg, id, run.CheckpointRequest{Memory: true}); err != nil {
				t.Fatalf("the next memory checkpoint: %v", err)
			}
			return 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := newHost(t, offhosttest.NewMemory(), "host-a", nil)
			keepMemory(t, a)
			a.manager.SetClock(func() time.Time { return time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) })
			created := a.startRun(t, []byte("state"))
			if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); err != nil {
				t.Fatalf("memory checkpoint: %v", err)
			}
			kept := a.imageIDs()
			if len(kept) != 1 {
				t.Fatalf("the checkpoint keeps images %v, want its one", kept)
			}
			want := act(t, a, created.ID)
			// Counted whole: the checkpoint's image is gone from the host,
			// and only what came after it is there.
			after := a.imageIDs()
			if len(after) != want || slices.Contains(after, kept[0]) {
				t.Fatalf("images after: %v, want the checkpoint's %v gone and %d other", after, kept, want)
			}
		})
	}
}

// A takeover claims the run with a running record that still names the
// stop's memory image, so that a second takeover comes back from it too.
func TestATakeoverKeepsTheMemoryImageInTheRunningRecord(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a, b, c := newHost(t, bucket, "host-a", nil), newHost(t, bucket, "host-b", nil), newHost(t, bucket, "host-c", nil)
	keepMemory(t, a)
	keepMemory(t, b)
	keepMemory(t, c)
	created := a.startRun(t, []byte("kept-through-two-takeovers"))
	stopped := a.stop(t, created.ID)
	image := stopped.Remote.MemorySnapshot
	if image == "" {
		t.Fatalf("the stop uploaded no memory image: %+v", stopped.Remote)
	}
	// Host a is lost (its daemon gone, its VM with it): b takes the run over.
	taken, err := b.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true})
	if err != nil {
		t.Fatalf("the first takeover: %v", err)
	}
	running, err := b.service.Latest(bg, created.ID)
	must(t, err)
	if running.State != run.RecordRunning || running.MemorySnapshot != image {
		t.Fatalf("the running record after the first takeover: %+v (resumed from %q)", running, taken.ResumedFrom)
	}
	// And then host b.
	again, err := c.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true})
	if err != nil {
		t.Fatalf("the second takeover: %v", err)
	}
	if again.ResumedFrom != run.ResumedFromMemory || !bytes.Equal(c.read(t, created.ID), []byte("kept-through-two-takeovers")) {
		t.Fatalf("the second takeover resumed from %q with %q", again.ResumedFrom, c.read(t, created.ID))
	}
	must(t, c.manager.Destroy(bg, created.ID))
}
