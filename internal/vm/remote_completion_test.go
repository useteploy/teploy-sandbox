//go:build unix

package vm

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
)

func TestCallerSnapshotUploadAcrossKeyChange(t *testing.T) {
	// The control: the same stop, resume under a new key and second stop,
	// with the caller snapshot's upload ended before the first stop. PASSES.
	t.Run("control: the upload ends before the stop", func(t *testing.T) { callerSnapshotAcrossAResume(t, false) })
	t.Run("the upload ends after the resume", func(t *testing.T) { callerSnapshotAcrossAResume(t, true) })
}

func callerSnapshotAcrossAResume(t *testing.T, uploadOutlastsTheResume bool) {
	bucket := offhosttest.NewMemory()
	kms := newTrackedCloudKMS()
	a := newPushedHost(t, bucket, bucket, "host-a", nil, "")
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
	a.write(t, runID, []byte("v1-at-snapshot"))

	held := holdManifestPut(bucket, 0)
	held.arm()
	done := make(chan error, 1)
	go func() {
		_, _, err := a.manager.SnapshotRemote(bg, runID)
		done <- err
	}()
	select {
	case <-held.reached:
	case err := <-done:
		t.Fatalf("the snapshot ended before its manifest was written: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the held manifest was never written")
	}

	if !uploadOutlastsTheResume {
		close(held.release)
		if err := <-done; err != nil {
			t.Fatalf("the caller snapshot: %v", err)
		}
	}
	// While the caller snapshot's upload stands: the run is stopped, and
	// resumed here under a new hold key.
	a.write(t, runID, []byte("v2-at-stop"))
	stop1, err := a.manager.Stop(bg, runID)
	must(t, err)
	if stop1.Remote == nil || stop1.Remote.State != run.RemoteDurable {
		t.Fatalf("first stop: %+v", stop1.Remote)
	}
	k2, _ := kms.mint(t, tenant, runID)
	if _, err := a.manager.ResumeWith(bg, runID, run.ResumeRequest{
		Keys:   &run.KeyBundle{Hold: copyKey(k2), Open: copyKeys(k1)},
		Bases:  a.blessed,
		Expect: &run.RemoteExpect{Generation: stop1.Remote.Generation, Snapshot: stop1.Remote.Snapshot, KID: k1.KID},
	}); err != nil {
		t.Fatalf("resume under k2: %v", err)
	}
	before, err := a.service.LatestPublic(bg, runID)
	must(t, err)
	if before.KID != k2.KID {
		t.Fatalf("after the resume the record is under %s, want k2 %s", before.KID, k2.KID)
	}

	if uploadOutlastsTheResume {
		close(held.release)
		if err := <-done; err != nil {
			t.Fatalf("the caller snapshot: %v", err)
		}
	}

	// The VM running now is k2's. Its next stop must be durable under k2.
	a.write(t, runID, []byte("v3-at-second-stop"))
	stop2, err := a.manager.Stop(bg, runID)
	must(t, err)
	after, err := a.service.LatestPublic(bg, runID)
	must(t, err)
	if stop2.Remote == nil || stop2.Remote.State != run.RemoteDurable {
		t.Errorf("the stop after the caller snapshot's upload ended is not durable: %+v", stop2.Remote)
	}
	if after.KID != k2.KID {
		t.Errorf("the stop after the caller snapshot's upload ended left the record under key %s (gen %d, %s): want k2 %s; k1, the key the resume retired, is %s",
			after.KID, after.Generation, after.State, k2.KID, k1.KID)
	}
}

func TestStaleCheckpointPreservesResumedVMCadence(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	now := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return clock }
	advance := func(d time.Duration) { clockMu.Lock(); clock = clock.Add(d); clockMu.Unlock() }
	a.manager.CheckpointInterval = time.Minute
	a.manager.SetClock(now)
	a.manager.Transfers = 8
	created := a.startRun(t, []byte("v1-at-checkpoint"))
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
	a.write(t, created.ID, []byte("v2-at-stop-on-a"))
	a.stop(t, created.ID)
	advance(2 * time.Minute)
	if _, err := a.manager.Resume(bg, created.ID, 0); err != nil {
		t.Fatalf("resume on a: %v", err)
	}
	if taken := a.manager.CheckpointDue(bg); taken != 0 {
		t.Fatalf("a checkpoint was due for the VM just resumed: %d taken", taken)
	}
	advance(30 * time.Second)
	close(release)
	fail <- errors.New("the held chunk could not be written")
	if err := <-done; err == nil {
		t.Fatal("the held checkpoint, its chunk refused, answered with success")
	}
	bucket.SetFail(nil)

	a.write(t, created.ID, []byte("v4-before-the-periodic-checkpoint"))
	advance(31 * time.Second)
	if taken := a.manager.CheckpointDue(bg); taken != 1 {
		t.Errorf("a minute after the resume, with the disk written to: %d periodic checkpoints taken, want 1", taken)
	}
}

func TestStaleExecPreservesReturnedVMReservation(t *testing.T) {
	bucket := offhosttest.NewMemory()
	a := newHost(t, bucket, "host-a", nil)
	b := newHost(t, bucket, "host-b", nil)
	created := a.startRun(t, []byte("v1"))
	if _, _, err := a.manager.CheckpointRun(bg, created.ID); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	// A command in flight in a's VM (admitted; its end is what Exec defers).
	old, err := a.manager.BeginExec(created.ID, run.LeaseCredential{})
	must(t, err)

	if _, err := b.manager.ResumeWith(bg, created.ID, run.ResumeRequest{Takeover: true}); err != nil {
		t.Fatalf("takeover on b: %v", err)
	}
	a.sync(t)
	must(t, a.manager.Destroy(bg, created.ID))
	b.write(t, created.ID, []byte("v2-on-b"))
	b.stop(t, created.ID)
	if _, err := a.manager.Resume(bg, created.ID, 0); err != nil {
		t.Fatalf("resume on a: %v", err)
	}

	// A command in flight in the VM running on a now.
	current, err := a.manager.BeginExec(created.ID, run.LeaseCredential{})
	must(t, err)
	defer current.Abandon()
	if _, err := a.manager.Stop(bg, created.ID); !errors.Is(err, run.ErrBusy) {
		t.Fatalf("a stop with a command in flight: %v, want ErrBusy", err)
	}
	// The earlier VM's command ends (its connection finally timed out).
	old.Abandon()
	if _, err := a.manager.Stop(bg, created.ID); !errors.Is(err, run.ErrBusy) {
		t.Errorf("a stop with a command in flight in the VM running now, after a command of the VM before it ended: %v, want ErrBusy", err)
	}
}
