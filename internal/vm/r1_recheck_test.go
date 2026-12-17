//go:build unix

package vm

// Tests of the re-check of the data path (reviewer A of PR #30, second
// pass), kept in the repository's words. The first two are the blocker:
// each failed before its fix.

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

// A checkpoint's record is written only for the VM the checkpoint was
// taken of, still running. The fence was the run's container generation,
// which a stop advances: a field of the registry's Run object, absent from
// a record, and zero in every Run built from one. So a run that left this
// host and came back (stopped here, resumed and stopped on another host,
// resumed here again) was a new Run at generation zero, the generation a
// checkpoint taken before the first stop had captured; that checkpoint's
// upload, still going, took the VM running now for its own and wrote its
// record over everything since. A takeover then came back with what the
// first stop made durable.
func TestACheckpointFromBeforeTheRunCameBackStandsOverNoLaterStop(t *testing.T) {
	for name, memory := range map[string]bool{"a memory checkpoint": true, "a disk-only checkpoint": false} {
		t.Run(name, func(t *testing.T) {
			bucket := offhosttest.NewMemory()
			a := newHost(t, bucket, "host-a", nil)
			b := newHost(t, bucket, "host-b", nil)
			c := newHost(t, bucket, "host-c", nil)
			if memory {
				keepMemory(t, a)
				keepMemory(t, b)
				keepMemory(t, c)
			}

			created := a.startRun(t, []byte("v1-at-checkpoint"))
			if memory {
				if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{}); err != nil {
					t.Fatalf("disk checkpoint: %v", err)
				}
			} else if _, _, err := a.manager.CheckpointRun(bg, created.ID); err != nil {
				t.Fatalf("disk checkpoint: %v", err)
			}
			a.write(t, created.ID, []byte("v1-at-checkpoint!"))

			held := holdManifestPut(bucket, 0)
			if memory {
				held.skip = 1
			}
			held.arm()
			done := make(chan error, 1)
			go func() {
				if memory {
					_, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true})
					done <- err
					return
				}
				_, _, err := a.manager.CheckpointRun(bg, created.ID)
				done <- err
			}()
			select {
			case <-held.reached:
			case err := <-done:
				t.Fatalf("the checkpoint ended before the held manifest was written: %v", err)
			case <-time.After(20 * time.Second):
				t.Fatal("the held manifest was never written")
			}

			// While the upload stands: stopped on a, resumed, written and
			// stopped on b, resumed on a.
			a.write(t, created.ID, []byte("v2-at-stop-on-a"))
			a.stop(t, created.ID)
			if _, err := b.manager.Resume(bg, created.ID, 0); err != nil {
				t.Fatalf("resume on b: %v", err)
			}
			b.write(t, created.ID, []byte("v3-at-stop-on-b"))
			stopped := b.stop(t, created.ID)
			stopSnapshot := stopped.Remote.Snapshot
			if _, err := a.manager.Resume(bg, created.ID, 0); err != nil {
				t.Fatalf("resume on a: %v", err)
			}
			before, err := a.service.Latest(bg, created.ID)
			must(t, err)
			if before.SnapshotID != stopSnapshot {
				t.Fatalf("after the resume the record names %s, want b's stop %s", before.SnapshotID, stopSnapshot)
			}

			close(held.release)
			got := <-done
			after, err := a.service.Latest(bg, created.ID)
			must(t, err)
			if after.SnapshotID != stopSnapshot || after.Generation != before.Generation {
				t.Errorf("the held checkpoint (%v) moved the record from gen %d snapshot %s memory %q to gen %d snapshot %s memory %q: a checkpoint from two stops ago, over b's stop",
					got, before.Generation, before.SnapshotID, before.MemorySnapshot, after.Generation, after.SnapshotID, after.MemorySnapshot)
			}

			// Host a is lost. A takeover comes back to what the last stop
			// made durable.
			resumed, err := c.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true})
			if err != nil {
				t.Fatalf("takeover: %v", err)
			}
			if read := c.read(t, created.ID); !bytes.Equal(read, []byte("v3-at-stop-on-b")) {
				t.Errorf("the takeover came back (%s) with %q, want what the last stop made durable, %q", resumed.ResumedFrom, read, "v3-at-stop-on-b")
			}
		})
	}
}

// The same hole by another road. b takes the run over while a's checkpoint
// uploads (a is thought lost); a learns of it, and its superseded copy is
// destroyed, for which no record is written; b stops the run, and it is
// resumed on a again: a new Run at generation zero.
func TestACheckpointFromBeforeATakeoverStandsOverNoLaterStop(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	c := newHost(t, bucket, "host-c", nil)
	created := a.startRun(t, []byte("v1-at-checkpoint"))
	if _, _, err := a.manager.CheckpointRun(bg, created.ID); err != nil {
		t.Fatalf("disk checkpoint: %v", err)
	}
	a.write(t, created.ID, []byte("v1-at-checkpoint!"))
	held := holdManifestPut(bucket, 0)
	held.arm()
	done := make(chan error, 1)
	go func() {
		_, _, err := a.manager.CheckpointRun(bg, created.ID)
		done <- err
	}()
	select {
	case <-held.reached:
	case err := <-done:
		t.Fatalf("the checkpoint ended before the held manifest was written: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the held manifest was never written")
	}

	if _, err := b.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true}); err != nil {
		t.Fatalf("takeover on b: %v", err)
	}
	a.sync(t)
	if got := a.get(t, created.ID); got.Remote == nil || got.Remote.State != run.RemoteSuperseded {
		t.Fatalf("a's copy after the takeover: %+v", got.Remote)
	}
	must(t, a.manager.Destroy(bg, created.ID))
	b.write(t, created.ID, []byte("v3-at-stop-on-b"))
	stopped := b.stop(t, created.ID)
	stopSnapshot := stopped.Remote.Snapshot
	if _, err := a.manager.Resume(bg, created.ID, 0); err != nil {
		t.Fatalf("resume on a: %v", err)
	}
	close(held.release)
	got := <-done
	after, err := a.service.Latest(bg, created.ID)
	must(t, err)
	if after.SnapshotID != stopSnapshot {
		t.Errorf("the held checkpoint (%v) moved the record to %s (gen %d): a checkpoint from before the takeover, over b's stop %s",
			got, after.SnapshotID, after.Generation, stopSnapshot)
	}
	if _, err := c.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true}); err != nil {
		t.Fatalf("takeover on c: %v", err)
	}
	if read := c.read(t, created.ID); !bytes.Equal(read, []byte("v3-at-stop-on-b")) {
		t.Errorf("the takeover on c came back with %q, want %q", read, "v3-at-stop-on-b")
	}
}

// While a checkpoint's upload of a run's earlier VM is still going, nothing
// that would race it starts for the VM running now: a second checkpoint and
// a key push are refused, on a Run built from a record for the run's return
// as on any other. (What held them off used to be the Run's own flag, which
// such a Run did not have.) Once that upload has ended, both go through.
func TestAStaleCheckpointUploadHoldsOffTheVMRunningNow(t *testing.T) {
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
	if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{}); err != nil {
		t.Fatalf("disk checkpoint: %v", err)
	}
	a.write(t, created.ID, []byte("v1-at-checkpoint!"))
	held := holdManifestPut(bucket, 1)
	held.arm()
	done := make(chan error, 1)
	go func() {
		_, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true})
		done <- err
	}()
	select {
	case <-held.reached:
	case err := <-done:
		t.Fatalf("the checkpoint ended before the held manifest was written: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the held manifest was never written")
	}

	// While the upload stands: stopped on a, resumed and stopped on b,
	// resumed on a.
	a.write(t, created.ID, []byte("v2-at-stop-on-a"))
	stopA, err := a.manager.Stop(bg, runID)
	must(t, err)
	k2, _ := kms.mint(t, tenant, runID)
	if _, err := b.manager.ResumeWith(bg, runID, run.ResumeRequest{
		Keys:   &run.KeyBundle{Hold: copyKey(k2), Open: copyKeys(k1)},
		Bases:  b.blessed,
		Expect: &run.RemoteExpect{Generation: stopA.Remote.Generation, Snapshot: stopA.Remote.Snapshot, KID: k1.KID},
	}); err != nil {
		t.Fatalf("resume on b: %v", err)
	}
	b.write(t, runID, []byte("v3-at-stop-on-b"))
	stopB, err := b.manager.Stop(bg, runID)
	must(t, err)
	k3, _ := kms.mint(t, tenant, runID)
	if _, err := a.manager.ResumeWith(bg, runID, run.ResumeRequest{
		Keys:   &run.KeyBundle{Hold: copyKey(k3), Open: copyKeys(k2, k1)},
		Bases:  a.blessed,
		Expect: &run.RemoteExpect{Generation: stopB.Remote.Generation, Snapshot: stopB.Remote.Snapshot, KID: k2.KID},
	}); err != nil {
		t.Fatalf("resume on a: %v", err)
	}
	k4, _ := kms.mint(t, tenant, runID)
	if _, err := a.manager.CheckpointExplicit(bg, runID, run.CheckpointRequest{}); !errors.Is(err, run.ErrBusy) {
		t.Errorf("a disk checkpoint of the VM running now, while the earlier VM's upload is in flight: %v, want ErrBusy", err)
	}
	if _, err := a.manager.CheckpointExplicit(bg, runID, run.CheckpointRequest{Memory: true}); !errors.Is(err, run.ErrBusy) {
		t.Errorf("a memory checkpoint of the VM running now, while the earlier VM's upload is in flight: %v, want ErrBusy", err)
	}
	if _, err := a.manager.PushRunKeys(bg, runID, run.PushKeysRequest{Mode: "rotate", Hold: copyKey(k4)}); !errors.Is(err, run.ErrBusy) {
		t.Errorf("a key push while the earlier VM's upload is in flight: %v, want ErrBusy", err)
	}

	close(held.release)
	if err := <-done; err == nil {
		t.Error("the earlier VM's checkpoint, its record refused, answered with success")
	}
	k5, _ := kms.mint(t, tenant, runID)
	if _, err := a.manager.CheckpointExplicit(bg, runID, run.CheckpointRequest{}); err != nil {
		t.Errorf("a checkpoint once the earlier upload has ended: %v", err)
	}
	if _, err := a.manager.PushRunKeys(bg, runID, run.PushKeysRequest{Mode: "rotate", Hold: copyKey(k5)}); err != nil {
		t.Errorf("a key push once the earlier upload has ended: %v", err)
	}
	must(t, a.manager.Destroy(bg, runID))
}

// A periodic checkpoint of a run's earlier VM whose upload fails once the
// run is back here moves no cadence of the VM running now: its next
// checkpoint is due an interval after its last one, not after that
// failure.
func TestAFailedCheckpointOfAnEarlierVMMovesNoCadenceOfTheVMRunningNow(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	a.manager.CheckpointInterval = time.Minute
	a.manager.SetClock(func() time.Time { return clock })
	a.manager.Transfers = 8
	created := a.startRun(t, []byte("v1-at-checkpoint"))
	// The first checkpoint goes up whole, with the base image: the one
	// after it is held at its first chunk, and then fails.
	if _, _, err := a.manager.CheckpointRun(bg, created.ID); err != nil {
		t.Fatalf("first checkpoint: %v", err)
	}
	a.write(t, created.ID, []byte("v1-at-checkpoint!"))
	reached, release := make(chan struct{}), make(chan struct{})
	fail := make(chan error, 1)
	var armed atomic.Bool
	armed.Store(true)
	bucket.SetFail(func(op, key string) error {
		if op == "put" && strings.HasSuffix(key, "/00000000") && armed.CompareAndSwap(true, false) {
			close(reached)
			<-release
			return <-fail
		}
		return nil
	})
	done := make(chan error, 1)
	go func() {
		_, _, err := a.manager.CheckpointRun(bg, created.ID)
		done <- err
	}()
	select {
	case <-reached:
	case err := <-done:
		t.Fatalf("the checkpoint ended before its first chunk was written: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the first chunk was never written")
	}

	// While the upload stands: stopped on a, resumed and stopped on b,
	// resumed on a.
	a.write(t, created.ID, []byte("v2-at-stop-on-a"))
	a.stop(t, created.ID)
	clock = clock.Add(2 * time.Minute)
	if _, err := b.manager.Resume(bg, created.ID, 0); err != nil {
		t.Fatalf("resume on b: %v", err)
	}
	b.write(t, created.ID, []byte("v3-at-stop-on-b"))
	b.stop(t, created.ID)
	clock = clock.Add(2 * time.Minute)
	if _, err := a.manager.Resume(bg, created.ID, 0); err != nil {
		t.Fatalf("resume on a: %v", err)
	}
	// The VM now running on a gets its cadence: none is due for a minute.
	if taken := a.manager.CheckpointDue(bg); taken != 0 {
		t.Fatalf("a checkpoint was due for the VM just resumed: %d taken", taken)
	}
	clock = clock.Add(30 * time.Second)
	close(release)
	fail <- errors.New("the held chunk could not be written")
	if err := <-done; err == nil {
		t.Fatal("the held checkpoint, its chunk refused, answered with success")
	}
	bucket.SetFail(nil)

	a.write(t, created.ID, []byte("v4-before-the-periodic-checkpoint"))
	clock = clock.Add(31 * time.Second)
	if taken := a.manager.CheckpointDue(bg); taken != 1 {
		t.Errorf("a minute after the resume, with the disk written to: %d periodic checkpoints taken, want 1", taken)
	}
}

// heldCheckpoint starts a memory checkpoint of a running run on a and holds
// its memory image's manifest (the last write before the record).
func heldCheckpoint(t *testing.T, a *remoteHost, bucket *offhosttest.Memory, id string) (*heldManifestPut, chan error) {
	t.Helper()
	if _, err := a.manager.CheckpointExplicit(bg, id, run.CheckpointRequest{}); err != nil {
		t.Fatalf("disk checkpoint: %v", err)
	}
	a.write(t, id, []byte("v1-at-checkpoint!"))
	held := holdManifestPut(bucket, 1)
	held.arm()
	done := make(chan error, 1)
	go func() {
		_, err := a.manager.CheckpointExplicit(bg, id, run.CheckpointRequest{Memory: true})
		done <- err
	}()
	select {
	case <-held.reached:
	case err := <-done:
		t.Fatalf("the checkpoint ended before the held manifest was written: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the held manifest was never written")
	}
	return held, done
}

// A destroy racing an explicit checkpoint's upload: the checkpoint's
// record is refused, the run stays destroyed, its images are gone from the
// host, and nothing of it is left in the bucket.
func TestADestroyDuringACheckpointsUpload(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	keepMemory(t, a)
	keepMemory(t, b)
	a.manager.Transfers = 8
	created := a.startRun(t, []byte("v1-at-checkpoint"))
	held, done := heldCheckpoint(t, a, bucket, created.ID)

	if err := a.manager.Destroy(bg, created.ID); err != nil {
		t.Fatalf("destroy during the upload: %v", err)
	}
	close(held.release)
	err := <-done
	if err == nil {
		t.Errorf("a checkpoint of a destroyed run answered with success")
	}
	latest, lerr := a.service.Latest(bg, created.ID)
	if lerr == nil && latest.State != run.RecordDestroyed {
		t.Errorf("after the destroy the record says %s (snapshot %s memory %q)", latest.State, latest.SnapshotID, latest.MemorySnapshot)
	}
	if ids := a.imageIDs(); len(ids) != 0 {
		t.Errorf("memory images left on the host after the destroy and the checkpoint's end: %v", ids)
	}
	if _, err := b.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true}); err == nil {
		t.Errorf("a destroyed run was taken over")
	}
	for range 3 {
		if err := a.manager.CollectRemote(bg); err != nil {
			t.Fatalf("collect: %v", err)
		}
	}
	if left := bucket.Keys(""); len(left) != 0 {
		t.Errorf("left in the bucket with no run left: %d objects, e.g. %v", len(left), left[:min(len(left), 6)])
	}
}

// A fork racing an explicit checkpoint's upload. Host a is then lost, and
// the parent comes back at its checkpoint.
func TestAForkDuringACheckpointsUpload(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	keepMemory(t, a)
	keepMemory(t, b)
	a.manager.Transfers = 8
	created := a.startRun(t, []byte("v1-at-checkpoint"))
	held, done := heldCheckpoint(t, a, bucket, created.ID)

	a.write(t, created.ID, []byte("v2-at-fork"))
	child, err := a.manager.Fork(bg, created.ID, run.ForkRequest{})
	if err != nil {
		t.Fatalf("fork during the upload: %v", err)
	}
	close(held.release)
	err = <-done
	if got := a.read(t, child.ID); !bytes.Equal(got, []byte("v2-at-fork")) {
		t.Errorf("the child reads %q", got)
	}
	if got := a.read(t, created.ID); !bytes.Equal(got, []byte("v2-at-fork")) {
		t.Errorf("the parent reads %q", got)
	}
	resumed, err := b.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true})
	if err != nil {
		t.Fatalf("takeover: %v", err)
	}
	if got := b.read(t, created.ID); !bytes.Equal(got, []byte("v1-at-checkpoint!")) {
		t.Errorf("the takeover came back (%s) with %q, want the checkpoint's", resumed.ResumedFrom, got)
	}
}

// A stop during a checkpoint's upload: the checkpoint's record is refused,
// the stop is durable, the checkpoint's image and snapshot are gone from
// the host, and a collection takes what it uploaded.
func TestAStopDuringACheckpointsUploadLeavesNothingBehind(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	keepMemory(t, a)
	keepMemory(t, b)
	a.manager.Transfers = 8
	created := a.startRun(t, []byte("v1-at-checkpoint"))
	held, done := heldCheckpoint(t, a, bucket, created.ID)

	a.write(t, created.ID, []byte("v2-at-stop"))
	stopped := a.stop(t, created.ID)
	close(held.release)
	err := <-done
	if err == nil {
		t.Errorf("a checkpoint whose record was refused answered with success")
	}
	latest, lerr := a.service.Latest(bg, created.ID)
	must(t, lerr)
	if latest.SnapshotID != stopped.Remote.Snapshot || latest.State != run.RecordStopped {
		t.Errorf("the record: %s snapshot %s, want the stop's %s", latest.State, latest.SnapshotID, stopped.Remote.Snapshot)
	}
	if ids := a.imageIDs(); len(ids) != 1 {
		t.Errorf("memory images on the host: %v, want the stop's one", ids)
	}
	for range 3 {
		if err := a.manager.CollectRemote(bg); err != nil {
			t.Fatalf("collect: %v", err)
		}
	}
	// The run resumes on b, with what the stop made durable.
	resumed, err := b.manager.Resume(bg, created.ID, 0)
	if err != nil {
		t.Fatalf("resume on b: %v", err)
	}
	if got := b.read(t, created.ID); !bytes.Equal(got, []byte("v2-at-stop")) {
		t.Errorf("b came back (%s) with %q", resumed.ResumedFrom, got)
	}
}

// keepMemoryAgain is keepMemory for a daemon started again: the same
// images directory as before.
func keepMemoryAgain(t *testing.T, h, previous *remoteHost) {
	t.Helper()
	h.driver.restoreReady = 200_000_000
	h.driver.reservePercent = 10
	images := newTestImagesAt(t, h.zfs, previous.driver.images.mountDir)
	images.mounts = jailSeeingMounts(images.mounts, h.hypervisor)
	h.driver.images = images
	h.manager.MemoryImages = h.driver
	h.hypervisor.outboxes = true
	h.hypervisor.outboxRoot = t.TempDir()
	speaksV3(h.testRig)
	if _, _, err := h.driver.Sweep(bg); err != nil {
		t.Fatalf("sweep: %v", err)
	}
}

// The daemon dies in the middle of a memory checkpoint's upload, and once
// more after a memory checkpoint that ended well. In both the run is
// there after the restart, comes back at what was made durable, and
// leaves no image behind once destroyed. (The first does not say whether
// it came back from the memory checkpoint's image or from its disk: the
// harness keeps the earlier image's dataset in place.)
func TestARestartAroundAMemoryCheckpoint(t *testing.T) {
	t.Run("mid upload", func(t *testing.T) {
		bucket := offhosttest.NewMemory()
		a := newHost(t, bucket, "host-a", nil)
		keepMemory(t, a)
		a.manager.Transfers = 8
		created := a.startRun(t, []byte("v1-at-checkpoint"))
		held, _ := heldCheckpoint(t, a, bucket, created.ID)
		t.Cleanup(func() { close(held.release) })

		a2 := a.restart(t)
		keepMemoryAgain(t, a2, a)
		a2.sync(t)
		a2.manager.Maintain(bg)
		resumed, err := a2.manager.Resume(bg, created.ID, 0)
		if err != nil {
			t.Fatalf("resume: %v", err)
		}
		if got := a2.read(t, created.ID); !bytes.Equal(got, []byte("v1-at-checkpoint")) {
			t.Errorf("came back (%s) with %q, want the first checkpoint's", resumed.ResumedFrom, got)
		}
		must(t, a2.manager.Destroy(bg, created.ID))
		a2.manager.Maintain(bg)
		if ids := a2.imageIDs(); len(ids) != 0 {
			t.Errorf("memory images left after the destroy: %v", ids)
		}
	})
	t.Run("after it", func(t *testing.T) {
		bucket := offhosttest.NewMemory()
		a := newHost(t, bucket, "host-a", nil)
		keepMemory(t, a)
		created := a.startRun(t, []byte("v1-at-checkpoint"))
		if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); err != nil {
			t.Fatalf("memory checkpoint: %v", err)
		}
		a.write(t, created.ID, []byte("lost-with-the-crash"))
		a2 := a.restart(t)
		keepMemoryAgain(t, a2, a)
		a2.sync(t)
		resumed, err := a2.manager.Resume(bg, created.ID, 0)
		if err != nil {
			t.Fatalf("resume: %v", err)
		}
		if got := a2.read(t, created.ID); !bytes.Equal(got, []byte("v1-at-checkpoint")) {
			t.Errorf("came back (%s) with %q, want the checkpoint's", resumed.ResumedFrom, got)
		}
		must(t, a2.manager.Destroy(bg, created.ID))
		a2.manager.Maintain(bg)
		if ids := a2.imageIDs(); len(ids) != 0 {
			t.Errorf("memory images left after the destroy: %v", ids)
		}
	})
}

// A stop and a resume while a checkpoint looks its snapshot over again,
// after its record was written: the checkpoint is of the VM there was
// before the stop. Without the guard after that look the resumed VM
// answered with that checkpoint, and took as its base a snapshot the stop
// had released.
func TestAStopAndResumeWhileACheckpointVerifiesLeavesTheResumedVMItsOwn(t *testing.T) {
	for name, memory := range map[string]bool{"a memory checkpoint": true, "a disk-only checkpoint": false} {
		t.Run(name, func(t *testing.T) {
			bucket := offhosttest.NewMemory()
			a := newHost(t, bucket, "host-a", nil)
			b := newHost(t, bucket, "host-b", nil)
			if memory {
				keepMemory(t, a)
				keepMemory(t, b)
			}
			created := a.startRun(t, []byte("v1-at-checkpoint"))
			if _, _, err := a.manager.CheckpointRun(bg, created.ID); err != nil {
				t.Fatalf("first checkpoint: %v", err)
			}
			a.write(t, created.ID, []byte("v1-at-checkpoint!"))

			// Hold the first read of a snapshot's objects after the next
			// write of the run's record: the checkpoint's second look.
			var mu sync.Mutex
			recordWritten, holding := false, false
			reached, release := make(chan struct{}), make(chan struct{})
			bucket.SetFail(func(op, key string) error {
				mu.Lock()
				if op == "put" && strings.Contains(key, "/run/") && !holding {
					recordWritten = true
				}
				hold := recordWritten && !holding && op != "put" && strings.Contains(key, "/snap/")
				if hold {
					holding = true
				}
				mu.Unlock()
				if hold {
					close(reached)
					<-release
				}
				return nil
			})
			done := make(chan error, 1)
			go func() {
				if memory {
					_, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true})
					done <- err
					return
				}
				_, _, err := a.manager.CheckpointRun(bg, created.ID)
				done <- err
			}()
			select {
			case <-reached:
			case err := <-done:
				t.Fatalf("the checkpoint ended before its second look: %v", err)
			case <-time.After(20 * time.Second):
				t.Fatal("the second look never came")
			}
			a.write(t, created.ID, []byte("v2-at-stop"))
			a.stop(t, created.ID)
			if _, err := a.manager.Resume(bg, created.ID, 0); err != nil {
				t.Fatalf("resume: %v", err)
			}
			close(release)
			<-done
			bucket.SetFail(nil)

			if got := a.get(t, created.ID); got.Remote != nil && got.Remote.LastCheckpoint != nil {
				t.Errorf("the resumed VM answers with a checkpoint of the VM before it: %+v", got.Remote.LastCheckpoint)
			}
			a.write(t, created.ID, []byte("v3-at-second-stop"))
			stopped, err := a.manager.Stop(bg, created.ID)
			if err != nil {
				t.Fatalf("second stop: %v", err)
			}
			if stopped.Remote == nil || stopped.Remote.State != run.RemoteDurable {
				t.Fatalf("the second stop is not durable: %+v", stopped.Remote)
			}
			if _, err := b.manager.Resume(bg, created.ID, 0); err != nil {
				t.Fatalf("resume on b: %v", err)
			}
			if got := b.read(t, created.ID); !bytes.Equal(got, []byte("v3-at-second-stop")) {
				t.Errorf("b came back with %q", got)
			}
		})
	}
}

// A resume that claims the run and then cannot boot it gives it back: the
// stopped record it writes still names the stop's memory image, and the
// next host comes back from it.
func TestAGivenBackRunStillNamesItsMemoryImage(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a, b, c := newHost(t, bucket, "host-a", nil), newHost(t, bucket, "host-b", nil), newHost(t, bucket, "host-c", nil)
	keepMemory(t, a)
	keepMemory(t, b)
	keepMemory(t, c)
	created := a.startRun(t, []byte("kept-through-a-give-back"))
	stopped := a.stop(t, created.ID)
	image := stopped.Remote.MemorySnapshot
	if image == "" {
		t.Fatalf("the stop uploaded no memory image: %+v", stopped.Remote)
	}
	b.hypervisor.startErr = errors.New("no VM starts on this host")
	b.hypervisor.restoreErr = errors.New("no VM is restored on this host")
	if _, err := b.manager.Resume(bg, created.ID, 0); err == nil {
		t.Fatal("the resume on b was to fail")
	}
	b.hypervisor.startErr = nil
	back, err := b.service.Latest(bg, created.ID)
	must(t, err)
	if back.State != run.RecordStopped || back.MemorySnapshot != image {
		t.Errorf("the given-back record: %s, memory %q, want stopped with %q", back.State, back.MemorySnapshot, image)
	}
	// And the host that gave it back says the same of the run.
	if view := b.get(t, created.ID); view.Remote == nil || view.Remote.MemorySnapshot != image {
		got := ""
		if view := b.get(t, created.ID); view.Remote != nil {
			got = view.Remote.MemorySnapshot
		}
		t.Errorf("the host that gave the run back reports memory %q, want the record's %q", got, image)
	}
	resumed, err := c.manager.Resume(bg, created.ID, 0)
	if err != nil {
		t.Fatalf("resume on c: %v", err)
	}
	if resumed.ResumedFrom != run.ResumedFromMemory || !bytes.Equal(c.read(t, created.ID), []byte("kept-through-a-give-back")) {
		t.Errorf("c resumed from %q with %q", resumed.ResumedFrom, c.read(t, created.ID))
	}
}

// A capture that fails once the guest is paused for it (here: the
// hypervisor refuses its snapshot) is charged like an attempt that fails
// later: the next is refused at once and allowed after a tenth of the
// window. It was never charged, so a caller retrying in a loop paused the
// guest again and again.
func TestAMemoryCheckpointThatFailsAfterPausingTheGuestIsCharged(t *testing.T) {
	a := newHost(t, offhosttest.NewMemory(), "host-a", nil)
	keepMemory(t, a)
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	a.manager.SetClock(func() time.Time { return clock })
	a.manager.MemoryCheckpointMin = 10 * time.Minute
	created := a.startRun(t, []byte("state"))
	machine := a.hypervisor.machine(containerName(created.ID))
	machine.snapshotErr = &hypervisorRefusal{action: "vm.snapshot", status: "500 Internal Server Error", body: "no"}
	if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); err == nil || errors.Is(err, run.ErrTooManyRequests) {
		t.Fatalf("the checkpoint with the hypervisor refusing its snapshot: %v", err)
	}
	machine.snapshotErr = nil
	// At once it is refused: the guest was paused once for nothing.
	if _, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); !errors.Is(err, run.ErrTooManyRequests) {
		t.Fatalf("at once after a checkpoint that failed after pausing the guest: %v, want %v", err, run.ErrTooManyRequests)
	}
	clock = clock.Add(61 * time.Second)
	if info, err := a.manager.CheckpointExplicit(bg, created.ID, run.CheckpointRequest{Memory: true}); err != nil || info == nil || !info.Memory {
		t.Fatalf("a minute after it: %+v, %v", info, err)
	}
	must(t, a.manager.Destroy(bg, created.ID))
}
