//go:build unix

package vm

// A periodic checkpoint's upload can outlast the VM it was taken of. These
// tests hold one while its run is stopped, resumed, moved to another host
// and brought back, and look at what its end does to the VM running then.

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
)

// heldPut is one write to the bucket, held until end is called with the
// error it is to fail with (nil: it goes through).
type heldPut struct {
	reached chan struct{}
	end     func(error)
	done    chan error
}

// holdCheckpoint starts a checkpoint of a running run and returns once its
// first write of a key that match accepts is held.
func holdCheckpoint(t *testing.T, manager *run.Manager, bucket *offhosttest.Memory, id string, match func(op, key string) bool) *heldPut {
	t.Helper()
	answer := make(chan error, 1)
	var once sync.Once
	h := &heldPut{
		reached: make(chan struct{}),
		end:     func(err error) { once.Do(func() { answer <- err }) },
		done:    make(chan error, 1),
	}
	var taken atomic.Bool
	bucket.SetFail(func(op, key string) error {
		if match(op, key) && taken.CompareAndSwap(false, true) {
			close(h.reached)
			return <-answer
		}
		return nil
	})
	t.Cleanup(func() { h.end(nil) })
	go func() {
		_, _, err := manager.CheckpointRun(bg, id)
		h.done <- err
	}()
	select {
	case <-h.reached:
	case err := <-h.done:
		t.Fatalf("the checkpoint ended before it was held: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the checkpoint never came to what was to be held")
	}
	return h
}

func manifestPut(op, key string) bool {
	return op == "put" && strings.Contains(key, "/snap/") && strings.HasSuffix(key, "/manifest")
}

func firstChunkPut(op, key string) bool {
	return op == "put" && strings.HasSuffix(key, "/00000000")
}

// The ways a run's VM can be replaced on host a while a checkpoint of it
// uploads. Each leaves the run running on a, its newest durable data
// "newest", and returns the snapshot that holds it.
var replacements = map[string]func(t *testing.T, a, b *remoteHost, id string) string{
	// The VM's name, and so its container ID, is the one it had.
	"stopped and resumed here": func(t *testing.T, a, _ *remoteHost, id string) string {
		a.write(t, id, []byte("newest"))
		stopped := a.stop(t, id)
		_, err := a.manager.Resume(bg, id, 0)
		must(t, err)
		return stopped.Remote.Snapshot
	},
	// The run is another Run object on a, built from b's record, with
	// its container generation back at zero.
	"stopped here, resumed and stopped elsewhere, resumed here": func(t *testing.T, a, b *remoteHost, id string) string {
		a.write(t, id, []byte("older"))
		a.stop(t, id)
		_, err := b.manager.Resume(bg, id, 0)
		must(t, err)
		b.write(t, id, []byte("newest"))
		stopped := b.stop(t, id)
		_, err = a.manager.Resume(bg, id, 0)
		must(t, err)
		return stopped.Remote.Snapshot
	},
	// a is thought lost, learns it was superseded, and gets the run back.
	"taken over and stopped elsewhere, resumed here": func(t *testing.T, a, b *remoteHost, id string) string {
		_, err := b.manager.ResumeWith(bg, id, run.ResumeRequest{Takeover: true})
		must(t, err)
		a.sync(t)
		if got := a.get(t, id); got.Remote == nil || got.Remote.State != run.RemoteSuperseded {
			t.Fatalf("a's copy after the takeover: %+v", got.Remote)
		}
		must(t, a.manager.Destroy(bg, id))
		b.write(t, id, []byte("newest"))
		stopped := b.stop(t, id)
		_, err = a.manager.Resume(bg, id, 0)
		must(t, err)
		return stopped.Remote.Snapshot
	},
}

// A checkpoint whose upload ends after its VM was replaced writes no
// record: it would name older data over the later stop's, and a takeover
// would come back to it.
func TestAStaleCheckpointWritesNoRecordOverALaterStop(t *testing.T) {
	for name, replace := range replacements {
		t.Run(name, func(t *testing.T) {
			bucket := offhosttest.NewMemory()
			a := newHost(t, bucket, "host-a", nil)
			b := newHost(t, bucket, "host-b", nil)
			c := newHost(t, bucket, "host-c", nil)
			created := a.startRun(t, []byte("first"))
			if _, taken, err := a.manager.CheckpointRun(bg, created.ID); err != nil || !taken {
				t.Fatalf("first checkpoint: taken %v, %v", taken, err)
			}
			a.write(t, created.ID, []byte("at the checkpoint"))
			held := holdCheckpoint(t, a.manager, bucket, created.ID, manifestPut)

			newest := replace(t, a, b, created.ID)
			before, err := a.service.Latest(bg, created.ID)
			must(t, err)
			if before.SnapshotID != newest {
				t.Fatalf("before the upload ends the record names %s, want the last stop's %s", before.SnapshotID, newest)
			}
			held.end(nil)
			ended := <-held.done
			after, err := a.service.Latest(bg, created.ID)
			must(t, err)
			if after.SnapshotID != newest || after.Generation != before.Generation {
				t.Errorf("the stale checkpoint (%v) moved the record from generation %d, %s, to generation %d, %s",
					ended, before.Generation, before.SnapshotID, after.Generation, after.SnapshotID)
			}

			// Host a is lost.
			_, err = c.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true})
			must(t, err)
			if read := c.read(t, created.ID); !bytes.Equal(read, []byte("newest")) {
				t.Errorf("a takeover came back with %q, want what the last stop made durable, %q", read, "newest")
			}
		})
	}
}

// A checkpoint verifies its snapshot after its record is written, and a
// stop does not wait for that. If the VM was replaced meanwhile, the one
// running now reports no checkpoint of the VM before it, and does not take
// as its base a snapshot the stop released.
func TestAStaleCheckpointIsNotBookedAfterItsVerification(t *testing.T) {
	for name, replace := range replacements {
		t.Run(name, func(t *testing.T) {
			bucket := offhosttest.NewMemory()
			a := newHost(t, bucket, "host-a", nil)
			b := newHost(t, bucket, "host-b", nil)
			created := a.startRun(t, []byte("first"))
			if _, _, err := a.manager.CheckpointRun(bg, created.ID); err != nil {
				t.Fatalf("first checkpoint: %v", err)
			}
			a.write(t, created.ID, []byte("at the checkpoint"))
			// The first look at a snapshot after the record's write.
			var recorded atomic.Bool
			held := holdCheckpoint(t, a.manager, bucket, created.ID, func(op, key string) bool {
				if op == "put" && strings.Contains(key, "/run/") {
					recorded.Store(true)
				}
				return recorded.Load() && op != "put" && strings.Contains(key, "/snap/")
			})

			replace(t, a, b, created.ID)
			held.end(nil)
			<-held.done
			bucket.SetFail(nil)
			if got := a.get(t, created.ID); got.Remote != nil && got.Remote.LastCheckpoint != nil {
				t.Errorf("the VM running now reports a checkpoint of the one before it: %+v", got.Remote.LastCheckpoint)
			}
			a.write(t, created.ID, []byte("after"))
			a.stop(t, created.ID)
			_, err := b.manager.Resume(bg, created.ID, 0)
			must(t, err)
			if read := b.read(t, created.ID); !bytes.Equal(read, []byte("after")) {
				t.Errorf("resumed elsewhere with %q, want %q", read, "after")
			}
		})
	}
}

// A stale checkpoint whose upload fails does not put off the next
// checkpoint of the VM running now.
func TestAStaleCheckpointsFailureMovesNoCadence(t *testing.T) {
	for name, replace := range replacements {
		t.Run(name, func(t *testing.T) {
			bucket := offhosttest.NewMemory()
			a := newHost(t, bucket, "host-a", nil)
			b := newHost(t, bucket, "host-b", nil)
			var offset atomic.Int64
			start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			a.manager.SetClock(func() time.Time { return start.Add(time.Duration(offset.Load())) })
			a.manager.CheckpointInterval = time.Minute
			created := a.startRun(t, []byte("first"))
			if _, _, err := a.manager.CheckpointRun(bg, created.ID); err != nil {
				t.Fatalf("first checkpoint: %v", err)
			}
			a.write(t, created.ID, []byte("at the checkpoint"))
			held := holdCheckpoint(t, a.manager, bucket, created.ID, firstChunkPut)

			replace(t, a, b, created.ID)
			if taken := a.manager.CheckpointDue(bg); taken != 0 {
				t.Fatalf("%d checkpoints were due for a VM just resumed", taken)
			}
			offset.Add(int64(30 * time.Second))
			held.end(errors.New("refused"))
			if err := <-held.done; err == nil {
				t.Fatal("a checkpoint whose chunk was refused answered with success")
			}
			bucket.SetFail(nil)
			a.write(t, created.ID, []byte("before the next checkpoint"))
			offset.Add(int64(31 * time.Second))
			if taken := a.manager.CheckpointDue(bg); taken != 1 {
				t.Errorf("a minute after the resume %d checkpoints were taken, want 1", taken)
			}
		})
	}
}

// While a stale checkpoint's upload is still going, a second checkpoint of
// the run and a push of a new key hold off, on a Run built from a record as
// on any other; both go through once it has ended.
func TestAStaleUploadHoldsOffACheckpointAndAKeyPush(t *testing.T) {
	bucket := offhosttest.NewMemory()
	kms := newTrackedCloudKMS()
	a := newPushedHost(t, bucket, bucket, "host-a", nil, "")
	b := newPushedHost(t, bucket, bucket, "host-b", nil, "")
	bases := mergeBlessed(a.blessed, b.blessed)
	const tenant = "acme"
	id := run.NewULID(time.Now())
	k1, _ := kms.mint(t, tenant, id)
	_, err := a.manager.Create(bg, run.CreateRequest{
		ID: id, Image: GoldenImage, Tenant: tenant,
		Keys: &run.KeyBundle{Hold: copyKey(k1)}, Bases: bases,
	})
	must(t, err)
	// The first checkpoint takes the base image up: the manifest held
	// after it is the second checkpoint's own.
	a.write(t, id, []byte("first"))
	if _, taken, err := a.manager.CheckpointRun(bg, id); err != nil || !taken {
		t.Fatalf("first checkpoint: taken %v, %v", taken, err)
	}
	a.write(t, id, []byte("at the checkpoint"))
	held := holdCheckpoint(t, a.manager, bucket, id, manifestPut)

	resume := func(on *pushedHost, stopped *run.Run, hold run.PushedKey, open ...run.PushedKey) {
		t.Helper()
		_, err := on.manager.ResumeWith(bg, id, run.ResumeRequest{
			Keys: &run.KeyBundle{Hold: copyKey(hold), Open: copyKeys(open...)}, Bases: bases,
			Expect: &run.RemoteExpect{Generation: stopped.Remote.Generation, Snapshot: stopped.Remote.Snapshot, KID: open[0].KID},
		})
		must(t, err)
	}
	a.write(t, id, []byte("older"))
	stopped := a.stop(t, id)
	k2, _ := kms.mint(t, tenant, id)
	resume(b, stopped, k2, k1)
	b.write(t, id, []byte("newest"))
	stopped = b.stop(t, id)
	k3, _ := kms.mint(t, tenant, id)
	resume(a, stopped, k3, k2, k1)

	a.write(t, id, []byte("after the return"))
	if _, taken, err := a.manager.CheckpointRun(bg, id); taken || err != nil {
		t.Errorf("a second checkpoint while the stale upload is going: taken %v, %v", taken, err)
	}
	k4, _ := kms.mint(t, tenant, id)
	if _, err := a.manager.PushRunKeys(bg, id, run.PushKeysRequest{Mode: "rotate", Hold: copyKey(k4)}); !errors.Is(err, run.ErrBusy) {
		t.Errorf("a key push while the stale upload is going: %v, want ErrBusy", err)
	}
	held.end(nil)
	<-held.done
	if _, taken, err := a.manager.CheckpointRun(bg, id); !taken || err != nil {
		t.Errorf("a checkpoint once the stale upload ended: taken %v, %v", taken, err)
	}
	k5, _ := kms.mint(t, tenant, id)
	if _, err := a.manager.PushRunKeys(bg, id, run.PushKeysRequest{Mode: "rotate", Hold: copyKey(k5)}); err != nil {
		t.Errorf("a key push once the stale upload ended: %v", err)
	}
}
