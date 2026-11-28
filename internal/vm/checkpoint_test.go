//go:build unix

package vm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost"
	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/s3"
)

// Flags off (--checkpoint-interval == 0): checkpointSec is refused 400 and a
// running run's JSON omits "remote" completely (byte-identical to main).
// Flags on: checkpointSec enforces [60, CheckpointInterval], and Fork inherits
// or overrides cleanly.
func TestCheckpointSecValidationAndFlagsOffIdentity(t *testing.T) {
	t.Run("flags off", func(t *testing.T) {
		rig := newRig(t, nil)
		if _, err := rig.manager.Create(bg, run.CreateRequest{
			Image:         GoldenImage,
			CheckpointSec: 60,
		}); !errors.Is(err, run.ErrBadRequest) {
			t.Fatalf("checkpointSec with feature off: got %v, want ErrBadRequest", err)
		}
		created, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
		must(t, err)
		raw, err := json.Marshal(created)
		must(t, err)
		if strings.Contains(string(raw), `"remote"`) || strings.Contains(string(raw), `"lastCheckpoint"`) {
			t.Fatalf("flags-off running run must omit remote/lastCheckpoint, got %s", raw)
		}
	})

	t.Run("flags on bounds and fork", func(t *testing.T) {
		rig := newRig(t, nil)
		rig.manager.CheckpointInterval = 5 * time.Minute

		for _, bad := range []int{-1, 1, 59, 301} {
			if _, err := rig.manager.Create(bg, run.CreateRequest{
				Image:         GoldenImage,
				CheckpointSec: bad,
			}); !errors.Is(err, run.ErrBadRequest) {
				t.Errorf("checkpointSec=%d: got %v, want ErrBadRequest", bad, err)
			}
		}

		r, err := rig.manager.Create(bg, run.CreateRequest{
			Image:         GoldenImage,
			CheckpointSec: 60,
		})
		must(t, err)

		// Fork rejects out-of-range checkpointSec.
		if _, err := rig.manager.Fork(bg, r.ID, run.ForkRequest{CheckpointSec: 30}); !errors.Is(err, run.ErrBadRequest) {
			t.Fatalf("fork checkpointSec=30: got %v, want ErrBadRequest", err)
		}
		if _, err := rig.manager.Fork(bg, r.ID, run.ForkRequest{CheckpointSec: 600}); !errors.Is(err, run.ErrBadRequest) {
			t.Fatalf("fork checkpointSec=600: got %v, want ErrBadRequest", err)
		}
		// Fork inherits cleanly when omitted and accepts a valid override.
		child1, err := rig.manager.Fork(bg, r.ID, run.ForkRequest{})
		must(t, err)
		child2, err := rig.manager.Fork(bg, r.ID, run.ForkRequest{CheckpointSec: 120})
		must(t, err)
		must(t, rig.manager.Destroy(bg, child1.ID))
		must(t, rig.manager.Destroy(bg, child2.ID))
		must(t, rig.manager.Destroy(bg, r.ID))
	})
}

// An unchanged disk (written == 0 since the last checkpoint) skips the tick
// with zero pause and zero upload; writing new data triggers an incremental
// checkpoint and updates remote.lastCheckpoint.
func TestCheckpointUnchangedDiskSkipsPauseAndUpload(t *testing.T) {
	bucket := offhosttest.NewMemory()
	hostA := newHost(t, bucket, "host-a", nil, func(_ *offhost.Config, m *run.Manager) {
		m.CheckpointInterval = time.Minute
	})

	created, err := hostA.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)
	machine := hostA.hypervisor.machine(containerName(created.ID))

	// Write data so disk is dirty, then take checkpoint 1.
	must(t, hostA.manager.WriteFile(bg, created.ID, run.LeaseCredential{}, "/work/a", strings.NewReader("alpha")))
	cp1, taken, err := hostA.manager.CheckpointRun(bg, created.ID)
	must(t, err)
	if !taken || cp1 == nil || cp1.Snapshot == "" || cp1.StoredBytes <= 0 {
		t.Fatalf("checkpoint 1: taken=%t cp=%+v", taken, cp1)
	}
	pausesAfter1 := countEvent(machine, "pause")
	objsAfter1 := len(bucket.Keys(""))
	if pausesAfter1 != 1 {
		t.Fatalf("expected 1 pause after cp1, got %d (%v)", pausesAfter1, machine.events)
	}

	// Unchanged disk: checkpoint 2 MUST be skipped with ZERO pause and ZERO upload.
	cp2, taken, err := hostA.manager.CheckpointRun(bg, created.ID)
	must(t, err)
	if taken || cp2 != nil {
		t.Fatalf("unchanged disk must skip checkpoint, got taken=%t cp=%+v", taken, cp2)
	}
	if got := countEvent(machine, "pause"); got != pausesAfter1 {
		t.Fatalf("unchanged disk paused the VM: before=%d after=%d", pausesAfter1, got)
	}
	if got := len(bucket.Keys("")); got != objsAfter1 {
		t.Fatalf("unchanged disk wrote objects to bucket: before=%d after=%d", objsAfter1, got)
	}

	// Write new data: checkpoint 3 runs and uploads incrementally against cp1.
	must(t, hostA.manager.WriteFile(bg, created.ID, run.LeaseCredential{}, "/work/b", strings.NewReader("beta")))
	cp3, taken, err := hostA.manager.CheckpointRun(bg, created.ID)
	must(t, err)
	if !taken || cp3 == nil || !cp3.Incremental || cp3.Snapshot == cp1.Snapshot {
		t.Fatalf("checkpoint 3: taken=%t cp=%+v (cp1=%+v)", taken, cp3, cp1)
	}

	// Verify GET /v1/runs/{id} reports remote.lastCheckpoint.
	view, err := hostA.manager.Get(created.ID)
	must(t, err)
	if view.Remote == nil || view.Remote.LastCheckpoint == nil {
		t.Fatalf("expected remote.lastCheckpoint on running run, got %+v", view.Remote)
	}
	if view.Remote.LastCheckpoint.Snapshot != cp3.Snapshot || !view.Remote.LastCheckpoint.Incremental || view.Remote.LastCheckpoint.StoredBytes != cp3.StoredBytes {
		t.Fatalf("unexpected remote.lastCheckpoint: %+v, want %+v", view.Remote.LastCheckpoint, cp3)
	}
}

// Checkpoints lift the idle rule: an active exec in flight does NOT block a
// checkpoint (and does NOT fail), while concurrent Stop/Destroy serialize
// cleanly with the capture phase without spurious 409 ErrBusy.
func TestCheckpointLiftsIdleRuleAndSerializesWithStop(t *testing.T) {
	t.Run("runs while exec is in flight", func(t *testing.T) {
		rig := newRig(t, nil)
		rig.manager.CheckpointInterval = time.Minute

		created, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
		must(t, err)
		must(t, rig.manager.WriteFile(bg, created.ID, run.LeaseCredential{}, "/work/busy", strings.NewReader("in-flight")))

		machine := rig.hypervisor.machine(containerName(created.ID))
		execStarted := make(chan struct{})
		releaseExec := make(chan struct{})
		machine.execFunc = func(cmd, _ string, _ map[string]string, _ time.Duration, stdout, _ io.Writer) (int, bool, error) {
			close(execStarted)
			<-releaseExec
			_, _ = io.WriteString(stdout, "done:"+cmd)
			return 0, false, nil
		}

		session, err := rig.manager.BeginExec(created.ID, run.LeaseCredential{})
		must(t, err)
		var out bytes.Buffer
		execDone := make(chan error, 1)
		go func() {
			code, timedOut, err := session.Exec(bg, "long-build", "", nil, time.Minute, &out, io.Discard)
			if err != nil || code != 0 || timedOut {
				execDone <- fmt.Errorf("code=%d timedOut=%t err=%v", code, timedOut, err)
				return
			}
			execDone <- nil
		}()

		<-execStarted
		// Caller Snapshot (which still requires idle) would return ErrBusy,
		// whereas periodic CheckpointRun MUST succeed while the exec runs!
		if _, err := rig.manager.Snapshot(bg, created.ID); !errors.Is(err, run.ErrBusy) {
			close(releaseExec)
			t.Fatalf("expected caller Snapshot to remain ErrBusy while exec runs, got %v", err)
		}
		cp, taken, err := rig.manager.CheckpointRun(bg, created.ID)
		if err != nil || !taken || cp == nil {
			close(releaseExec)
			t.Fatalf("CheckpointRun while exec in flight failed: taken=%t cp=%+v err=%v", taken, cp, err)
		}

		close(releaseExec)
		must(t, <-execDone)
		if out.String() != "done:long-build" {
			t.Fatalf("exec output = %q", out.String())
		}
	})

	t.Run("stop serializes cleanly with concurrent checkpoint", func(t *testing.T) {
		rig := newRig(t, nil)
		rig.manager.CheckpointInterval = time.Minute

		for i := range 6 {
			r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
			must(t, err)
			must(t, rig.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/data", strings.NewReader(fmt.Sprintf("v%d", i))))

			var wg sync.WaitGroup
			wg.Add(2)
			var stopErr error
			go func() {
				defer wg.Done()
				_, _, _ = rig.manager.CheckpointRun(bg, r.ID)
			}()
			go func() {
				defer wg.Done()
				_, stopErr = rig.manager.Stop(bg, r.ID)
			}()
			wg.Wait()
			if stopErr != nil {
				t.Fatalf("iter %d: concurrent Stop returned error: %v", i, stopErr)
			}
			must(t, rig.manager.Destroy(bg, r.ID))
		}
	})
}

// Locally, a running run keeps at most its last 2 checkpoint snapshots; older
// checkpoints are released automatically, and both Destroy and crash recovery
// (LoadState) sweep any remaining local checkpoint snapshots cleanly.
func TestCheckpointLocalRetentionKeepsLastTwoAndCleansUp(t *testing.T) {
	rig := newRig(t, nil)
	stateDir := t.TempDir()
	_, err := rig.manager.LoadState(bg, stateDir)
	must(t, err)
	rig.manager.CheckpointInterval = time.Minute

	created, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)

	var snaps []string
	for i := range 4 {
		must(t, rig.manager.WriteFile(bg, created.ID, run.LeaseCredential{}, "/work/step", strings.NewReader(fmt.Sprintf("step-%d", i))))
		cp, taken, err := rig.manager.CheckpointRun(bg, created.ID)
		must(t, err)
		if !taken || cp == nil {
			t.Fatalf("step %d: expected checkpoint taken", i)
		}
		snaps = append(snaps, cp.Snapshot)
	}

	// Only the last 2 local checkpoints should still exist on the ZFS pool,
	// and local-only lastCheckpoint.snapshot must not leak raw ZFS pool paths.
	for i, id := range snaps {
		if strings.ContainsAny(id, "/@") {
			t.Fatalf("checkpoint %d exposed raw ZFS ref %q", i, id)
		}
		ref := rig.driver.volumes.NewRef(id)
		exists, err := rig.zfs.Exists(bg, ref)
		must(t, err)
		want := i >= len(snaps)-2
		if exists != want {
			t.Fatalf("checkpoint %d (%s): exists=%t, want %t", i, ref, exists, want)
		}
	}

	// Simulate sudden daemon crash and restart on the same pool + stateDir:
	// Sweep + LoadState must remove the running run's volume AND both
	// persisted checkpoint snapshots, leaving the pool pristine!
	restarted := newRig(t, rig)
	_, _, err = restarted.driver.Sweep(bg)
	must(t, err)
	loaded, err := restarted.manager.LoadState(bg, stateDir)
	must(t, err)
	if loaded != 0 {
		t.Fatalf("expected 0 stopped runs after crash, got %d", loaded)
	}
	assertPool(t, restarted.zfs, pristine...)
}

// Host A runs with periodic checkpoints (both on a never-stopped run and after
// a stop/resume cycle) and dies suddenly without stopping. Host B takes over
// and cold-boots the run at the newest durable checkpoint, byte-exact.
func TestCheckpointOffHostIncrementalAndHostLossTakeover(t *testing.T) {
	bucket := offhosttest.NewMemory()
	hostA := newHost(t, bucket, "host-a", nil, func(_ *offhost.Config, m *run.Manager) {
		m.CheckpointInterval = time.Minute
	})
	hostB := newHost(t, bucket, "host-b", nil)

	// 1. Never-stopped run on Host A -> two checkpoints -> Host A dies -> Host B takes over.
	r1, err := hostA.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)
	must(t, hostA.manager.WriteFile(bg, r1.ID, run.LeaseCredential{}, "/work/file1", strings.NewReader("ckpt-one")))
	cp1, taken, err := hostA.manager.CheckpointRun(bg, r1.ID)
	must(t, err)
	if !taken || cp1 == nil {
		t.Fatalf("cp1 not taken")
	}
	must(t, hostA.manager.WriteFile(bg, r1.ID, run.LeaseCredential{}, "/work/file2", strings.NewReader("ckpt-two")))
	cp2, taken, err := hostA.manager.CheckpointRun(bg, r1.ID)
	must(t, err)
	if !taken || cp2 == nil || !cp2.Incremental {
		t.Fatalf("cp2 expected incremental, got taken=%t cp=%+v", taken, cp2)
	}

	// Host A vanishes (never calls Stop). Host B takes over!
	takenOver, err := hostB.manager.ResumeWith(bg, r1.ID, run.ResumeRequest{Takeover: true})
	must(t, err)
	if takenOver.State != run.StateRunning {
		t.Fatalf("takenOver state = %q", takenOver.State)
	}
	got1, err := hostB.manager.ReadFile(bg, r1.ID, "/work/file1")
	must(t, err)
	got2, err := hostB.manager.ReadFile(bg, r1.ID, "/work/file2")
	must(t, err)
	if string(got1) != "ckpt-one" || string(got2) != "ckpt-two" {
		t.Fatalf("takeover bytes = (%q, %q), want (ckpt-one, ckpt-two)", got1, got2)
	}

	// 2. Run stopped at S1, resumed on Host B, writes new data, checkpoints C3,
	//    then stops cleanly on Host B -> stop uploads incrementally against C3!
	hostB.manager.CheckpointInterval = time.Minute
	stopped, err := hostB.manager.Stop(bg, r1.ID)
	must(t, err)
	if stopped.Remote == nil || stopped.Remote.State != run.RemoteDurable {
		t.Fatalf("expected durable stop, got %+v", stopped.Remote)
	}
	_, err = hostB.manager.Resume(bg, r1.ID, 0)
	must(t, err)
	must(t, hostB.manager.WriteFile(bg, r1.ID, run.LeaseCredential{}, "/work/file3", strings.NewReader("after-resume")))
	cp3, taken, err := hostB.manager.CheckpointRun(bg, r1.ID)
	must(t, err)
	if !taken || cp3 == nil || !cp3.Incremental {
		t.Fatalf("cp3 expected incremental against stop snapshot, got taken=%t cp=%+v", taken, cp3)
	}

	// Host B dies; a fresh Host C takes over and gets file3 (C3 is newer than S1)!
	hostC := newHost(t, bucket, "host-c", nil)
	_, err = hostC.manager.ResumeWith(bg, r1.ID, run.ResumeRequest{Takeover: true})
	must(t, err)
	got3, err := hostC.manager.ReadFile(bg, r1.ID, "/work/file3")
	must(t, err)
	if string(got3) != "after-resume" {
		t.Fatalf("takeover after stop+checkpoint got %q, want after-resume", got3)
	}
	// Clean stop after checkpoint on Host C: stop builds cleanly on C3.
	stopped2, err := hostC.manager.Stop(bg, r1.ID)
	must(t, err)
	if stopped2.Remote == nil || stopped2.Remote.State != run.RemoteDurable {
		t.Fatalf("clean stop after takeover: %+v", stopped2.Remote)
	}
}

// Key custody (pushed mode): checkpoints seal under the run's current hold key
// (and switch to the new hold key after POST /v1/runs/{id}/keys rotation),
// pin the checkpoint manifest in the running record's sealed section, and
// allow takeover with expect.generation behind the checkpointed generation.
func TestCheckpointPushedKeyCustodyTakeoverAndKeyRotation(t *testing.T) {
	bucket := offhosttest.NewMemory()
	hostA := newPushedHost(t, bucket, bucket, "host-a", nil, "")
	hostB := newPushedHost(t, bucket, bucket, "host-b", nil, "")
	hostA.manager.CheckpointInterval = time.Minute

	kms := newTrackedCloudKMS()
	tenant := "acme"
	runID := run.NewULID(time.Now())
	k1, _ := kms.mint(t, tenant, runID)
	k2, _ := kms.mint(t, tenant, runID)
	k3, _ := kms.mint(t, tenant, runID)

	_, err := hostA.manager.Create(bg, run.CreateRequest{
		ID:     runID,
		Image:  GoldenImage,
		Tenant: tenant,
		Keys:   &run.KeyBundle{Hold: copyKey(k1)},
		Bases:  hostA.blessed,
	})
	must(t, err)

	// Checkpoint 1 under K1 (generation 1).
	must(t, hostA.manager.WriteFile(bg, runID, run.LeaseCredential{}, "/work/k1.txt", strings.NewReader("under-k1")))
	cp1, taken, err := hostA.manager.CheckpointRun(bg, runID)
	must(t, err)
	if !taken || cp1 == nil {
		t.Fatal("cp1 under K1 was not taken")
	}

	// Push new hold key K2 on the running run; next checkpoint must use K2!
	_, err = hostA.manager.PushRunKeys(bg, runID, run.PushKeysRequest{
		Mode:   "rotate",
		Tenant: tenant,
		Hold:   copyKey(k2),
	})
	must(t, err)
	must(t, hostA.manager.WriteFile(bg, runID, run.LeaseCredential{}, "/work/k2.txt", strings.NewReader("under-k2")))
	cp2, taken, err := hostA.manager.CheckpointRun(bg, runID)
	must(t, err)
	if !taken || cp2 == nil || !cp2.Incremental {
		t.Fatalf("cp2 under K2: taken=%t cp=%+v", taken, cp2)
	}

	// Host A dies mid-run. Host B takes over with expect.generation=1 (from
	// before cp2 advanced to gen 2) and expect.kid=k2.KID, opening K2+K1 and
	// taking ownership under K3.
	blessedAll := map[string]string{}
	for k, v := range hostA.blessed {
		blessedAll[k] = v
	}
	for k, v := range hostB.blessed {
		blessedAll[k] = v
	}
	_, err = hostB.manager.ResumeWith(bg, runID, run.ResumeRequest{
		Takeover: true,
		Keys:     &run.KeyBundle{Hold: copyKey(k3), Open: []run.PushedKey{k2, k1}},
		Bases:    blessedAll,
		Expect:   &run.RemoteExpect{Generation: 1, KID: k2.KID},
	})
	must(t, err)

	got1, err := hostB.manager.ReadFile(bg, runID, "/work/k1.txt")
	must(t, err)
	got2, err := hostB.manager.ReadFile(bg, runID, "/work/k2.txt")
	must(t, err)
	if string(got1) != "under-k1" || string(got2) != "under-k2" {
		t.Fatalf("custody takeover bytes = (%q, %q), want (under-k1, under-k2)", got1, got2)
	}
}

func countEvent(m *fakeMachine, event string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.events {
		if e == event {
			n++
		}
	}
	return n
}

// Regression test (Opus 5.5 review B1): a lost response on OffHost.Advance (the
// record lands in S3 but the PUT returns an error) or a post-Advance Verify
// failure must NOT stall subsequent checkpoints or leave live.remoteGen behind.
func TestCheckpointRecoversFromLostAdvanceAnswerAndFailedVerify(t *testing.T) {
	t.Run("lost advance answer recovers on next tick", func(t *testing.T) {
		bucket := offhosttest.NewMemory()
		var dropRecordReply atomic.Bool
		wrapped := &hookedObjects{
			Objects: bucket,
			putHook: func(ctx context.Context, key string, body []byte, opts s3.PutOptions) error {
				err := bucket.Put(ctx, key, body, opts)
				if err == nil && strings.Contains(key, "/run/") && dropRecordReply.Swap(false) {
					return errors.New("simulated lost reply after write landed")
				}
				return err
			},
		}
		hostA := newHostObjs(t, bucket, wrapped, "host-a", nil, nil, func(_ *offhost.Config, m *run.Manager) {
			m.CheckpointInterval = time.Minute
		})

		r, err := hostA.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
		must(t, err)
		must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/a", strings.NewReader("v1")))
		_, taken, err := hostA.manager.CheckpointRun(bg, r.ID)
		must(t, err)
		if !taken {
			t.Fatal("cp1 not taken")
		}

		// cp2: Advance lands at generation 2 in S3, but the reply is lost!
		must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/b", strings.NewReader("v2")))
		dropRecordReply.Store(true)
		if _, _, err := hostA.manager.CheckpointRun(bg, r.ID); err == nil {
			t.Fatal("expected cp2 to report error on lost reply")
		}

		// cp3 (even with disk unchanged!) must catch up to generation 2 and
		// succeed instead of looping on generation-1 conflict forever.
		cp3, taken, err := hostA.manager.CheckpointRun(bg, r.ID)
		must(t, err)
		if !taken || cp3 == nil {
			t.Fatalf("cp3 did not recover from lost Advance reply: taken=%t cp=%+v", taken, cp3)
		}
		// cp4 with new writes must advance cleanly to generation 3!
		must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/c", strings.NewReader("v3")))
		cp4, taken, err := hostA.manager.CheckpointRun(bg, r.ID)
		must(t, err)
		if !taken || cp4 == nil || cp4.Snapshot == cp3.Snapshot {
			t.Fatalf("cp4 after recovery: taken=%t cp=%+v", taken, cp4)
		}
	})

	t.Run("failed post-advance verify still advances remoteGen", func(t *testing.T) {
		bucket := offhosttest.NewMemory()
		var failNextHead atomic.Bool
		wrapped := &hookedObjects{
			Objects: bucket,
			headHook: func(ctx context.Context, key string) (s3.Object, error) {
				if failNextHead.Swap(false) {
					return s3.Object{}, errors.New("simulated transient verify error")
				}
				return bucket.Head(ctx, key)
			},
		}
		hostA := newHostObjs(t, bucket, wrapped, "host-a", nil, nil, func(_ *offhost.Config, m *run.Manager) {
			m.CheckpointInterval = time.Minute
		})

		r, err := hostA.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
		must(t, err)
		must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/a", strings.NewReader("v1")))
		_, taken, err := hostA.manager.CheckpointRun(bg, r.ID)
		must(t, err)
		if !taken {
			t.Fatal("cp1 not taken")
		}

		// cp2: Advance lands gen 2, then Verify hits transient Head error.
		must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/b", strings.NewReader("v2")))
		failNextHead.Store(true)
		// Trigger failure during post-record Verify (Head on chunks/manifest).
		_, _, _ = hostA.manager.CheckpointRun(bg, r.ID)
		failNextHead.Store(false)

		// Subsequent checkpoint must NOT stall on generation conflict.
		must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/c", strings.NewReader("v3")))
		cp3, taken, err := hostA.manager.CheckpointRun(bg, r.ID)
		must(t, err)
		if !taken || cp3 == nil {
			t.Fatalf("cp3 stalled after failed verify: taken=%t cp=%+v", taken, cp3)
		}
	})
}

// Regression test (Opus 5.5 review B2): a Destroy racing an in-flight
// checkpoint Advance must NEVER lose its tombstone or resurrect the run after
// SyncRemote.
func TestCheckpointDestroyRaceNeverResurrectsRun(t *testing.T) {
	bucket := offhosttest.NewMemory()
	recordPutEntered := make(chan struct{})
	releaseRecordPut := make(chan struct{})
	var armed atomic.Bool
	wrapped := &hookedObjects{
		Objects: bucket,
		putHook: func(ctx context.Context, key string, body []byte, opts s3.PutOptions) error {
			if strings.Contains(key, "/run/") && armed.CompareAndSwap(true, false) {
				close(recordPutEntered)
				<-releaseRecordPut
			}
			return bucket.Put(ctx, key, body, opts)
		},
	}
	hostA := newHostObjs(t, bucket, wrapped, "host-a", nil, nil, func(_ *offhost.Config, m *run.Manager) {
		m.CheckpointInterval = time.Minute
	})
	hostB := newHost(t, bucket, "host-b", nil)

	r, err := hostA.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)
	must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/a", strings.NewReader("v1")))
	_, taken, err := hostA.manager.CheckpointRun(bg, r.ID)
	must(t, err)
	if !taken {
		t.Fatal("cp1 not taken")
	}

	// Start cp2 and pause right inside its S3 record PUT (while holding checkpointAdvancing).
	must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/b", strings.NewReader("v2")))
	armed.Store(true)
	cpDone := make(chan struct{})
	go func() {
		defer close(cpDone)
		_, _, _ = hostA.manager.CheckpointRun(bg, r.ID)
	}()
	<-recordPutEntered

	// Start Destroy concurrently: it MUST wait for checkpointAdvancing, then
	// write the tombstone at the next generation after cp2!
	destroyErr := make(chan error, 1)
	go func() {
		destroyErr <- hostA.manager.Destroy(bg, r.ID)
	}()
	time.Sleep(25 * time.Millisecond)
	close(releaseRecordPut)
	must(t, <-destroyErr)
	<-cpDone

	// Sync on both hosts: the destroyed run MUST stay gone!
	hostA.sync(t)
	hostB.sync(t)
	if _, err := hostA.manager.Get(r.ID); !errors.Is(err, run.ErrNotFound) {
		t.Fatalf("destroyed run resurrected on hostA: %v", err)
	}
	if _, err := hostB.manager.Get(r.ID); !errors.Is(err, run.ErrNotFound) {
		t.Fatalf("destroyed run resurrected on hostB: %v", err)
	}
}

// Regression test (Opus 5.5 review S1): if a checkpoint's off-host upload
// fails during a transient outage and no further writes happen, the next tick
// MUST retry uploading the existing local checkpoint without pausing again.
func TestCheckpointFailedUploadRetriesOnUnchangedDiskWithoutRepause(t *testing.T) {
	bucket := offhosttest.NewMemory()
	hostA := newHost(t, bucket, "host-a", nil, func(_ *offhost.Config, m *run.Manager) {
		m.CheckpointInterval = time.Minute
	})

	r, err := hostA.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)
	machine := hostA.hypervisor.machine(containerName(r.ID))

	must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/a", strings.NewReader("v1")))
	bucket.SetFail(func(op, _ string) error {
		if op == "put" {
			return errors.New("simulated s3 outage")
		}
		return nil
	})
	if _, _, err := hostA.manager.CheckpointRun(bg, r.ID); err == nil {
		t.Fatal("expected cp1 upload to fail during outage")
	}
	pausesAfterFail := countEvent(machine, "pause")
	if pausesAfterFail != 1 {
		t.Fatalf("expected 1 pause on failed upload, got %d", pausesAfterFail)
	}

	// Outage clears; disk is UNCHANGED. Next tick MUST upload the local
	// checkpoint WITHOUT pausing the VM again!
	bucket.SetFail(nil)
	cp, taken, err := hostA.manager.CheckpointRun(bg, r.ID)
	must(t, err)
	if !taken || cp == nil || cp.StoredBytes <= 0 {
		t.Fatalf("retry on unchanged disk failed: taken=%t cp=%+v", taken, cp)
	}
	if got := countEvent(machine, "pause"); got != pausesAfterFail {
		t.Fatalf("retry on unchanged disk paused VM again: before=%d after=%d", pausesAfterFail, got)
	}
}

// Regression test (Opus 5.5 review S2): rotating a running run's hold key is
// refused with ErrBusy while a periodic checkpoint upload is in flight so no
// upload can land a manifest under the retired key after rotation commits.
func TestCheckpointBlocksRunningKeyRotationWhileUploading(t *testing.T) {
	bucket := offhosttest.NewMemory()
	chunkPutEntered := make(chan struct{})
	releaseChunkPut := make(chan struct{})
	var armed atomic.Bool
	wrapped := &hookedObjects{
		Objects: bucket,
		putHook: func(ctx context.Context, key string, body []byte, opts s3.PutOptions) error {
			if strings.HasSuffix(key, "/00000000") && armed.CompareAndSwap(true, false) {
				close(chunkPutEntered)
				<-releaseChunkPut
			}
			return bucket.Put(ctx, key, body, opts)
		},
	}
	hostA := newPushedHost(t, bucket, wrapped, "host-a", nil, "")
	hostA.manager.CheckpointInterval = time.Minute

	kms := newTrackedCloudKMS()
	tenant := "acme"
	runID := run.NewULID(time.Now())
	k1, _ := kms.mint(t, tenant, runID)
	k2, _ := kms.mint(t, tenant, runID)

	_, err := hostA.manager.Create(bg, run.CreateRequest{
		ID:     runID,
		Image:  GoldenImage,
		Tenant: tenant,
		Keys:   &run.KeyBundle{Hold: copyKey(k1)},
		Bases:  hostA.blessed,
	})
	must(t, err)
	must(t, hostA.manager.WriteFile(bg, runID, run.LeaseCredential{}, "/work/data", strings.NewReader("payload")))

	armed.Store(true)
	cpDone := make(chan error, 1)
	go func() {
		_, _, err := hostA.manager.CheckpointRun(bg, runID)
		cpDone <- err
	}()
	<-chunkPutEntered

	// Rotation MUST return ErrBusy while checkpoint upload is in flight.
	if _, err := hostA.manager.PushRunKeys(bg, runID, run.PushKeysRequest{
		Mode:   "rotate",
		Tenant: tenant,
		Hold:   copyKey(k2),
	}); !errors.Is(err, run.ErrBusy) {
		close(releaseChunkPut)
		t.Fatalf("PushRunKeys during checkpoint upload: got %v, want ErrBusy", err)
	}

	close(releaseChunkPut)
	must(t, <-cpDone)
}

// Regression test (Opus 5.5 review S3): an invalid checkpointSec on Fork MUST
// be rejected before pausing/capturing the source so no ZFS snapshot leaks.
func TestCheckpointBadForkSecDoesNotCaptureOrLeakSnapshot(t *testing.T) {
	rig := newRig(t, nil)
	rig.manager.CheckpointInterval = 5 * time.Minute

	r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)
	machine := rig.hypervisor.machine(containerName(r.ID))

	if _, err := rig.manager.Fork(bg, r.ID, run.ForkRequest{CheckpointSec: 30}); !errors.Is(err, run.ErrBadRequest) {
		t.Fatalf("fork checkpointSec=30: got %v, want ErrBadRequest", err)
	}
	if countEvent(machine, "pause") != 0 {
		t.Fatalf("bad fork checkpointSec paused the source: %v", machine.events)
	}
	must(t, rig.manager.Destroy(bg, r.ID))
	assertPool(t, rig.zfs, pristine...)
}

// Regression test (Opus 5.5 Round 2 N1): if the VERY FIRST checkpoint (gen 1)
// of a never-stopped run lands in S3 with a lost reply (leaving remoteGen==0
// locally) and the run is then destroyed, Destroy MUST still write a tombstone
// so neither host resurrects the run on SyncRemote or Takeover.
func TestCheckpointGen0LostFirstRecordThenDestroy(t *testing.T) {
	bucket := offhosttest.NewMemory()
	var dropFirstRecordReply atomic.Bool
	wrapped := &hookedObjects{
		Objects: bucket,
		putHook: func(ctx context.Context, key string, body []byte, opts s3.PutOptions) error {
			err := bucket.Put(ctx, key, body, opts)
			if err == nil && strings.Contains(key, "/run/") && dropFirstRecordReply.Swap(false) {
				return errors.New("simulated lost reply on first checkpoint record")
			}
			return err
		},
	}
	hostA := newHostObjs(t, bucket, wrapped, "host-a", nil, nil, func(_ *offhost.Config, m *run.Manager) {
		m.CheckpointInterval = time.Minute
	})
	hostB := newHost(t, bucket, "host-b", nil)

	r, err := hostA.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)
	must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/secret", strings.NewReader("must-not-resurrect")))

	// First checkpoint (gen 1) lands in S3, but the reply is lost so remoteGen stays 0.
	dropFirstRecordReply.Store(true)
	if _, _, err := hostA.manager.CheckpointRun(bg, r.ID); err == nil {
		t.Fatal("expected cp1 to fail on lost reply")
	}

	// Destroy immediately while remoteGen == 0: must write RecordDestroyed at gen 2!
	must(t, hostA.manager.Destroy(bg, r.ID))

	// Neither host may resurrect the run on SyncRemote or Takeover!
	hostA.sync(t)
	hostB.sync(t)
	if _, err := hostA.manager.Get(r.ID); !errors.Is(err, run.ErrNotFound) {
		t.Fatalf("destroyed run resurrected on hostA: %v", err)
	}
	if _, err := hostB.manager.Get(r.ID); !errors.Is(err, run.ErrNotFound) {
		t.Fatalf("destroyed run resurrected on hostB: %v", err)
	}
	if _, err := hostB.manager.ResumeWith(bg, r.ID, run.ResumeRequest{Takeover: true}); !errors.Is(err, run.ErrNotFound) {
		t.Fatalf("takeover of destroyed run succeeded or returned wrong error: %v", err)
	}
}

// Regression test (Opus 5.5 Round 3 follow-up): if gen-1 checkpoint lands with
// a lost reply, then the run is stopped while its stop upload fails (leaving
// remoteGen==0 with firstRecordTried==true), Destroy on the stopped run must
// still succeed and tombstone the landed running record so another host cannot
// resurrect it.
func TestCheckpointGen0LostFirstRecordStopFailThenDestroy(t *testing.T) {
	bucket := offhosttest.NewMemory()
	var dropFirstRecordReply atomic.Bool
	var failUploads atomic.Bool
	wrapped := &hookedObjects{
		Objects: bucket,
		putHook: func(ctx context.Context, key string, body []byte, opts s3.PutOptions) error {
			if failUploads.Load() && strings.Contains(key, "/snap/") {
				return errors.New("simulated stop upload failure")
			}
			err := bucket.Put(ctx, key, body, opts)
			if err == nil && strings.Contains(key, "/run/") && dropFirstRecordReply.Swap(false) {
				return errors.New("simulated lost reply on first checkpoint record")
			}
			return err
		},
	}
	hostA := newHostObjs(t, bucket, wrapped, "host-a", nil, nil, func(_ *offhost.Config, m *run.Manager) {
		m.CheckpointInterval = time.Minute
	})
	hostB := newHost(t, bucket, "host-b", nil)

	r, err := hostA.manager.Create(bg, run.CreateRequest{Image: GoldenImage})
	must(t, err)
	must(t, hostA.manager.WriteFile(bg, r.ID, run.LeaseCredential{}, "/work/secret", strings.NewReader("stopped-must-delete")))

	dropFirstRecordReply.Store(true)
	if _, _, err := hostA.manager.CheckpointRun(bg, r.ID); err == nil {
		t.Fatal("expected cp1 to fail on lost reply")
	}

	// Stop the run while snapshot uploads fail so stop's publish stays pending
	// with remoteGen == 0 while gen-1 RecordRunning sits in S3.
	failUploads.Store(true)
	if _, err := hostA.manager.Stop(bg, r.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	failUploads.Store(false)

	// Destroy on the stopped run must adopt the landed running gen 1 and write
	// the tombstone at gen 2.
	must(t, hostA.manager.Destroy(bg, r.ID))

	hostA.sync(t)
	hostB.sync(t)
	if _, err := hostA.manager.Get(r.ID); !errors.Is(err, run.ErrNotFound) {
		t.Fatalf("destroyed stopped run resurrected on hostA: %v", err)
	}
	if _, err := hostB.manager.Get(r.ID); !errors.Is(err, run.ErrNotFound) {
		t.Fatalf("destroyed stopped run resurrected on hostB: %v", err)
	}
	if _, err := hostB.manager.ResumeWith(bg, r.ID, run.ResumeRequest{Takeover: true}); !errors.Is(err, run.ErrNotFound) {
		t.Fatalf("takeover of destroyed stopped run succeeded or returned wrong error: %v", err)
	}
}

type hookedObjects struct {
	offhost.Objects
	putHook  func(ctx context.Context, key string, body []byte, opts s3.PutOptions) error
	headHook func(ctx context.Context, key string) (s3.Object, error)
}

func (h *hookedObjects) Put(ctx context.Context, key string, body []byte, opts s3.PutOptions) error {
	if h.putHook != nil {
		return h.putHook(ctx, key, body, opts)
	}
	return h.Objects.Put(ctx, key, body, opts)
}

func (h *hookedObjects) Head(ctx context.Context, key string) (s3.Object, error) {
	if h.headHook != nil {
		return h.headHook(ctx, key)
	}
	return h.Objects.Head(ctx, key)
}
