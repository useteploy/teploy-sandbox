//go:build unix

package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/guest"
	"github.com/useteploy/teploy-sandbox/internal/run"
)

// newPausedRig sets up a memory-snapshot rig with paused grace enabled,
// controllable clock, and controllable host MemAvailable.
func newPausedRig(t *testing.T, grace time.Duration, availMB int) (*testRig, *time.Time, *atomic.Int64) {
	t.Helper()
	rig := newMemoryRig(t, nil)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	var avail atomic.Int64
	avail.Store(int64(availMB))

	rig.driver.now = clock
	rig.driver.hostMemory = func() (int, error) { return int(avail.Load()), nil }
	rig.driver.setWarm(WarmConfig{HeadroomMB: 1024})
	rig.driver.SetStopGrace(grace)

	// Every booted and restored VM speaks v3; paused resume does NOT require
	// VMGenIDSeen, while restored VMs do.
	rig.hypervisor.onStart = func(m *fakeMachine) {
		if m.inbox != "" {
			m.restoredOp = handshakeOK
		} else {
			m.restoredOp = func(nowNs int64, _ []byte) (guest.RestoredResult, error) {
				return guest.RestoredResult{VMGenIDSeen: false, Reseeded: true, ClockNs: time.Now().UnixNano()}, nil
			}
		}
	}
	return rig, &now, &avail
}

// A stop with --vm-stop-grace keeps the VM paused after saving and sealing its
// memory image (never resuming between snapshot and pause), keeps its network
// and egress proxy alive, and resumes in place on the next Resume.
func TestPausedGraceSameHostResumeKeepsVMAndNetwork(t *testing.T) {
	rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)

	// Wire the fake network + egress spy so we verify the slot, tap, IP, MAC,
	// and egress proxy survive a grace stop/resume untouched.
	fakeNet := newFakeNetwork(t)
	rig.driver.network = fakeNet

	var closedProxies []string
	var proxyMu sync.Mutex
	proxyStarts := 0
	rig.manager.Egress = &spyEgressPool{
		gateway: fakeNet.Gateway().String(),
		onStart: func(runID string) {
			proxyMu.Lock()
			proxyStarts++
			proxyMu.Unlock()
		},
		onClose: func(runID string) {
			proxyMu.Lock()
			closedProxies = append(closedProxies, runID)
			proxyMu.Unlock()
		},
	}

	created, err := rig.manager.Create(bg, run.CreateRequest{
		Image:   GoldenImage,
		Network: run.NetworkAllowlist,
		Limits:  &run.Limits{MemoryMB: 256, CPUs: 1},
	})
	must(t, err)
	must(t, rig.manager.WriteFile(bg, created.ID, run.LeaseCredential{}, "/work/hello", strings.NewReader("paused-ok")))

	machine := rig.hypervisor.machine(containerName(created.ID))
	origMAC := machine.netMAC
	if origMAC == "" {
		t.Fatal("expected network MAC on created VM")
	}

	stopped, err := rig.manager.Stop(bg, created.ID)
	must(t, err)
	if stopped.State != run.StateStopped {
		t.Fatalf("stopped state = %q", stopped.State)
	}
	mv := memoryView(t, rig.manager, created.ID)
	if mv.State != run.MemorySaved || !mv.Paused || mv.Image == "" {
		t.Fatalf("expected saved+paused memory view, got %+v", mv)
	}
	// Crucial invariant: the VM was paused, snapshotted, limit restored, and
	// NEVER resumed or killed during the stop.
	wantEvents := []string{"add-net", "sync", "pause", "raise-limit", "snapshot", "restore-limit"}
	if !slices.Equal(machine.events, wantEvents) {
		t.Fatalf("stop events = %v, want %v", machine.events, wantEvents)
	}
	if !rig.driver.HasPaused(created.ID) || rig.driver.PausedCount() != 1 {
		t.Fatalf("expected paused VM tracked for %s", created.ID)
	}
	proxyMu.Lock()
	if len(closedProxies) != 0 {
		t.Fatalf("egress proxy must stay alive during stop grace, got closed=%v", closedProxies)
	}
	proxyMu.Unlock()

	// Resume within grace: resumes the exact same VM in place, steps its clock
	// (even with VMGenIDSeen=false), does not boot or restore a second VM,
	// keeps the same MAC & egress proxy, and releases the sealed memory image.
	resumed, err := rig.manager.Resume(bg, created.ID, 0)
	must(t, err)
	if resumed.ResumedFrom != run.ResumedFromPaused {
		t.Fatalf("ResumedFrom = %q, want %q", resumed.ResumedFrom, run.ResumedFromPaused)
	}
	if resumed.Memory != nil {
		t.Fatalf("expected nil Memory on running run, got %+v", resumed.Memory)
	}
	if len(rig.hypervisor.started) != 1 || len(rig.hypervisor.restored) != 0 {
		t.Fatalf("expected 1 start and 0 restores, got starts=%d restores=%d", len(rig.hypervisor.started), len(rig.hypervisor.restored))
	}
	if rig.hypervisor.machine(containerName(created.ID)) != machine {
		t.Fatal("expected exact same fakeMachine after paused resume")
	}
	if machine.netMAC != origMAC {
		t.Fatalf("MAC changed across paused resume: %q -> %q", origMAC, machine.netMAC)
	}
	if rig.driver.HasPaused(created.ID) {
		t.Fatal("paused map still has entry after resume")
	}
	if len(rig.imageIDs()) != 0 {
		t.Fatalf("expected memory image released after paused resume, still have %v", rig.imageIDs())
	}
	proxyMu.Lock()
	if proxyStarts != 1 || len(closedProxies) != 0 {
		t.Fatalf("expected egress proxy untouched (starts=%d, closed=%v)", proxyStarts, closedProxies)
	}
	proxyMu.Unlock()
	got, err := rig.manager.ReadFile(bg, created.ID, "/work/hello")
	must(t, err)
	if string(got) != "paused-ok" {
		t.Fatalf("file content = %q, want paused-ok", got)
	}
	// Also verify network was never detached during stop/resume.
	if fakeNet.attached[containerName(created.ID)] == nil {
		t.Fatal("network attachment lost across paused stop/resume")
	}
	// Verify VM is genuinely running and stepped clock via Restored.
	if len(machine.entropySeen) != 1 {
		t.Fatalf("expected 1 Restored handshake call on paused resume, got %d", len(machine.entropySeen))
	}
}

// Pre-v3 guest agents fall back to the clock-step shell script during paused
// resume and still resume cleanly from "paused".
func TestPausedGracePreV3AgentClockFallback(t *testing.T) {
	rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
	rig.hypervisor.onStart = func(m *fakeMachine) {
		m.restoredOp = nil // pre-v3: returns CodeUnsupportedVersion
	}

	created, err := rig.manager.Create(bg, run.CreateRequest{
		Image:  GoldenImage,
		Limits: &run.Limits{MemoryMB: 256, CPUs: 1},
	})
	must(t, err)
	_, err = rig.manager.Stop(bg, created.ID)
	must(t, err)

	resumed, err := rig.manager.Resume(bg, created.ID, 0)
	must(t, err)
	if resumed.ResumedFrom != run.ResumedFromPaused {
		t.Fatalf("ResumedFrom = %q, want %q", resumed.ResumedFrom, run.ResumedFromPaused)
	}
}

// Advancing time past --vm-stop-grace causes Reap to evict the paused VM and
// close its egress proxy while keeping the sealed memory image intact, so the
// next Resume seamlessly falls back to "memory".
func TestPausedGraceExpiryEvictsAndFallsBackToMemory(t *testing.T) {
	rig, now, _ := newPausedRig(t, 2*time.Minute, 8192)

	var closedProxies []string
	var proxyMu sync.Mutex
	rig.manager.Egress = &spyEgressPool{
		onClose: func(runID string) {
			proxyMu.Lock()
			closedProxies = append(closedProxies, runID)
			proxyMu.Unlock()
		},
	}

	created, err := rig.manager.Create(bg, run.CreateRequest{
		Image:  GoldenImage,
		Limits: &run.Limits{MemoryMB: 256, CPUs: 1},
	})
	must(t, err)
	machine := rig.hypervisor.machine(containerName(created.ID))

	_, err = rig.manager.Stop(bg, created.ID)
	must(t, err)
	if !memoryView(t, rig.manager, created.ID).Paused {
		t.Fatal("expected Paused=true immediately after stop")
	}

	// Not expired yet at +1m59s.
	*now = now.Add(2*time.Minute - time.Second)
	rig.manager.Reap(bg)
	if !rig.driver.HasPaused(created.ID) || !memoryView(t, rig.manager, created.ID).Paused {
		t.Fatal("evicted before grace elapsed")
	}

	// Expired at +2m01s.
	*now = now.Add(2 * time.Second)
	rig.manager.Reap(bg)
	if rig.driver.HasPaused(created.ID) {
		t.Fatal("paused VM was not evicted after grace elapsed")
	}
	if !machine.isDead() {
		t.Fatal("evicted paused VM process was not killed")
	}
	mv := memoryView(t, rig.manager, created.ID)
	if mv.Paused || mv.State != run.MemorySaved {
		t.Fatalf("after eviction expected saved+!paused, got %+v", mv)
	}
	proxyMu.Lock()
	if !slices.Contains(closedProxies, created.ID) {
		t.Fatalf("expected egress proxy closed on eviction, closed=%v", closedProxies)
	}
	proxyMu.Unlock()

	// Next resume falls back cleanly to the sealed memory image.
	resumed, err := rig.manager.Resume(bg, created.ID, 0)
	must(t, err)
	if resumed.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("ResumedFrom = %q, want %q", resumed.ResumedFrom, run.ResumedFromMemory)
	}
}

// Under host MemAvailable pressure, paused VMs are evicted strictly LRU
// (oldest stopped first) until headroom is restored, leaving newer paused VMs
// in grace.
func TestPausedGraceMemAvailablePressureEvictsLRU(t *testing.T) {
	rig, now, avail := newPausedRig(t, 10*time.Minute, 8192)
	// Headroom floor is 1024 MiB.
	// When each 256 MiB VM is killed, simulate reclaiming MemoryLimitMB(256) MiB.
	var evictOrder []string
	var evictMu sync.Mutex

	ids := make([]string, 3)
	for i := range 3 {
		r, err := rig.manager.Create(bg, run.CreateRequest{
			Image:  GoldenImage,
			Limits: &run.Limits{MemoryMB: 256, CPUs: 1},
		})
		must(t, err)
		ids[i] = r.ID
	}

	// Stop A at t0, B at t0+10s, C at t0+20s.
	for i, id := range ids {
		*now = now.Add(10 * time.Second)
		_, err := rig.manager.Stop(bg, id)
		must(t, err)
		if !rig.driver.HasPaused(id) {
			t.Fatalf("run %d (%s) not paused", i, id)
		}
	}

	// Wrap eviction hook to record order and simulate host memory recovery.
	origHook := rig.driver.onPausedEvicted
	rig.driver.SetPausedEvictHook(func(runID string) {
		evictMu.Lock()
		evictOrder = append(evictOrder, runID)
		evictMu.Unlock()
		avail.Add(int64(MemoryLimitMB(256)))
		if origHook != nil {
			origHook(runID)
		}
	})

	// Drop MemAvailable below the 1024 MiB floor by 1.5x one VM's limit so
	// exactly 2 VMs (A, then B) must be evicted while C stays paused.
	vmCost := int64(MemoryLimitMB(256))
	avail.Store(1024 - vmCost - vmCost/2)

	rig.manager.Reap(bg)

	evictMu.Lock()
	gotOrder := slices.Clone(evictOrder)
	evictMu.Unlock()
	if !slices.Equal(gotOrder, []string{ids[0], ids[1]}) {
		t.Fatalf("LRU eviction order = %v, want [%s %s]", gotOrder, ids[0], ids[1])
	}
	if rig.driver.HasPaused(ids[0]) || rig.driver.HasPaused(ids[1]) || !rig.driver.HasPaused(ids[2]) {
		t.Fatalf("paused states = (%t, %t, %t), want (false, false, true)",
			rig.driver.HasPaused(ids[0]), rig.driver.HasPaused(ids[1]), rig.driver.HasPaused(ids[2]))
	}

	// Still-paused C resumes in place ("paused"); evicted A resumes from
	// "memory" once memory is available (without evicting anything else).
	resC, err := rig.manager.Resume(bg, ids[2], 0)
	must(t, err)
	if resC.ResumedFrom != run.ResumedFromPaused {
		t.Fatalf("C ResumedFrom = %q, want %q", resC.ResumedFrom, run.ResumedFromPaused)
	}
	resA, err := rig.manager.Resume(bg, ids[0], 0)
	must(t, err)
	if resA.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("A ResumedFrom = %q, want %q", resA.ResumedFrom, run.ResumedFromMemory)
	}
}

// At --vm-max-runs, a paused VM in grace yields LRU to an incoming Create
// instead of failing 503 ErrAtCapacity.
func TestPausedGraceMaxRunsEvictsOldestForIncomingCreate(t *testing.T) {
	rig, now, _ := newPausedRig(t, 10*time.Minute, 8192)
	rig.driver.MaxRuns = 2

	r1, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)
	r2, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)

	// Stop r1 -> active=1, paused=1 (total == MaxRuns == 2).
	*now = now.Add(time.Second)
	_, err = rig.manager.Stop(bg, r1.ID)
	must(t, err)
	if !rig.driver.HasPaused(r1.ID) {
		t.Fatal("r1 should be paused")
	}

	// Creating r3 must NOT fail ErrAtCapacity: it evicts paused r1 and succeeds.
	r3, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)
	if rig.driver.HasPaused(r1.ID) {
		t.Fatal("paused r1 should have been evicted to make room for r3")
	}

	// With 2 active runs (r2, r3) and 0 paused, a 4th create MUST fail 503.
	if _, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}}); !errors.Is(err, run.ErrAtCapacity) {
		t.Fatalf("expected ErrAtCapacity with 2 active runs, got %v", err)
	}

	// Free r2 and verify evicted r1 still resumes cleanly from memory.
	must(t, rig.manager.Destroy(bg, r2.ID))
	res1, err := rig.manager.Resume(bg, r1.ID, 0)
	must(t, err)
	if res1.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("evicted r1 ResumedFrom = %q, want %q", res1.ResumedFrom, run.ResumedFromMemory)
	}
	must(t, rig.manager.Destroy(bg, r3.ID))
}

// If a paused VM dies during grace, fails vm.resume, or fails the clock
// handshake, Resume tears it down cleanly and falls back to the memory image
// (or to disk if the memory image is also unusable).
func TestPausedGraceFallbackOnDeathOrFailure(t *testing.T) {
	t.Run("vm dies while paused", func(t *testing.T) {
		rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
		r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
		must(t, err)
		m := rig.hypervisor.machine(containerName(r.ID))
		_, err = rig.manager.Stop(bg, r.ID)
		must(t, err)

		m.die(MachineExit{Signal: syscall.SIGKILL}, 0)
		// Wait briefly for watchPaused to clean up.
		deadline := time.Now().Add(2 * time.Second)
		for rig.driver.HasPaused(r.ID) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if rig.driver.HasPaused(r.ID) {
			t.Fatal("watchPaused did not evict dead paused VM")
		}
		res, err := rig.manager.Resume(bg, r.ID, 0)
		must(t, err)
		if res.ResumedFrom != run.ResumedFromMemory {
			t.Fatalf("ResumedFrom = %q, want %q", res.ResumedFrom, run.ResumedFromMemory)
		}
	})

	t.Run("vm.resume fails", func(t *testing.T) {
		rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
		r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
		must(t, err)
		m := rig.hypervisor.machine(containerName(r.ID))
		_, err = rig.manager.Stop(bg, r.ID)
		must(t, err)

		m.mu.Lock()
		m.resumeErr = errors.New("hypervisor resume failed")
		m.mu.Unlock()

		res, err := rig.manager.Resume(bg, r.ID, 0)
		must(t, err)
		if res.ResumedFrom != run.ResumedFromMemory {
			t.Fatalf("ResumedFrom = %q, want %q", res.ResumedFrom, run.ResumedFromMemory)
		}
		if !m.isDead() {
			t.Fatal("failed paused VM was not killed on fallback")
		}
	})

	t.Run("clock handshake fails", func(t *testing.T) {
		rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
		r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
		must(t, err)
		m := rig.hypervisor.machine(containerName(r.ID))
		_, err = rig.manager.Stop(bg, r.ID)
		must(t, err)

		m.mu.Lock()
		m.restoredOp = func(int64, []byte) (guest.RestoredResult, error) {
			return guest.RestoredResult{}, errors.New("guest clock broken")
		}
		m.mu.Unlock()

		res, err := rig.manager.Resume(bg, r.ID, 0)
		must(t, err)
		if res.ResumedFrom != run.ResumedFromMemory {
			t.Fatalf("ResumedFrom = %q, want %q", res.ResumedFrom, run.ResumedFromMemory)
		}
		if !m.isDead() {
			t.Fatal("failed-clock paused VM was not killed on fallback")
		}
	})

	t.Run("both paused and memory image fail falls back to disk", func(t *testing.T) {
		rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
		r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
		must(t, err)
		m := rig.hypervisor.machine(containerName(r.ID))
		_, err = rig.manager.Stop(bg, r.ID)
		must(t, err)

		m.mu.Lock()
		m.resumeErr = errors.New("resume failed")
		m.mu.Unlock()
		// Also break the memory restore path.
		rig.hypervisor.onStart = func(rm *fakeMachine) {
			if rm.inbox != "" {
				rm.restoreErr = errors.New("corrupt memory image")
			}
		}

		res, err := rig.manager.Resume(bg, r.ID, 0)
		must(t, err)
		if res.ResumedFrom != run.ResumedFromDisk {
			t.Fatalf("ResumedFrom = %q, want %q", res.ResumedFrom, run.ResumedFromDisk)
		}
	})
}

// Destroy and daemon Shutdown immediately evict paused VMs and never leave a
// VM paused during shutdown.
func TestPausedGraceEvictedOnDestroyAndShutdown(t *testing.T) {
	rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)

	r1, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)
	m1 := rig.hypervisor.machine(containerName(r1.ID))
	_, err = rig.manager.Stop(bg, r1.ID)
	must(t, err)
	if !rig.driver.HasPaused(r1.ID) {
		t.Fatal("r1 should be paused")
	}

	// Destroy immediately kills paused VM and clears pool.
	must(t, rig.manager.Destroy(bg, r1.ID))
	if rig.driver.HasPaused(r1.ID) || !m1.isDead() {
		t.Fatal("Destroy did not evict paused VM")
	}

	// Shutdown evicts existing paused VMs and does not keep newly stopped ones paused.
	r2, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)
	r3, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)
	m2 := rig.hypervisor.machine(containerName(r2.ID))
	m3 := rig.hypervisor.machine(containerName(r3.ID))
	_, err = rig.manager.Stop(bg, r2.ID)
	must(t, err)
	if !rig.driver.HasPaused(r2.ID) {
		t.Fatal("r2 should be paused before shutdown")
	}

	rig.manager.Shutdown(bg)
	if rig.driver.PausedCount() != 0 {
		t.Fatalf("PausedCount after Shutdown = %d, want 0", rig.driver.PausedCount())
	}
	if !m2.isDead() || !m3.isDead() {
		t.Fatalf("expected all VMs killed on shutdown: m2.dead=%t m3.dead=%t", m2.isDead(), m3.isDead())
	}
}

// Concurrent eviction and Resume for the same run never race or collide on
// netns/volume/egress: every iteration succeeds from either "paused" or "memory".
func TestPausedGraceConcurrentEvictAndResumeNoRace(t *testing.T) {
	rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
	for i := range 8 {
		r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
		must(t, err)
		_, err = rig.manager.Stop(bg, r.ID)
		must(t, err)

		var wg sync.WaitGroup
		wg.Add(2)
		var res *run.Run
		var resErr error
		go func() {
			defer wg.Done()
			_, _ = rig.driver.EvictPaused(bg, r.ID)
		}()
		go func() {
			defer wg.Done()
			res, resErr = rig.manager.Resume(bg, r.ID, 0)
		}()
		wg.Wait()
		if resErr != nil {
			t.Fatalf("iter %d: concurrent resume failed: %v", i, resErr)
		}
		if res.ResumedFrom != run.ResumedFromPaused && res.ResumedFrom != run.ResumedFromMemory {
			t.Fatalf("iter %d: unexpected ResumedFrom = %q", i, res.ResumedFrom)
		}
		must(t, rig.manager.Destroy(bg, r.ID))
	}
}

// Flags-off identity: when --vm-stop-grace is 0, MemoryView JSON has no
// "paused" field, stop immediately kills the VM, and Resume returns "memory".
func TestPausedGraceOffIsByteIdentical(t *testing.T) {
	rig := newMemoryRig(t, nil)
	speaksV3(rig)
	if rig.driver.StopGrace() != 0 {
		t.Fatalf("default StopGrace = %s, want 0", rig.driver.StopGrace())
	}

	r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)
	m := rig.hypervisor.machine(containerName(r.ID))

	stopped, err := rig.manager.Stop(bg, r.ID)
	must(t, err)
	if !m.isDead() {
		t.Fatal("VM must be killed immediately when StopGrace == 0")
	}
	raw, err := json.Marshal(stopped.Memory)
	must(t, err)
	if strings.Contains(string(raw), `"paused"`) {
		t.Fatalf("flags-off MemoryView JSON must omit paused field, got %s", raw)
	}
	resumed, err := rig.manager.Resume(bg, r.ID, 0)
	must(t, err)
	if resumed.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("ResumedFrom = %q, want %q", resumed.ResumedFrom, run.ResumedFromMemory)
	}
}

// Regression test (Opus 5.5 review #1): CPU and network counters are NOT
// double-counted when the same VM resumes in place across one or more paused
// grace cycles, and still add cleanly when a later resume boots a new VM.
func TestPausedGraceUsageNotDoubleCounted(t *testing.T) {
	rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
	cgroups := t.TempDir()
	rig.driver.hypervisor = cgroupHypervisor{fakeHypervisor: rig.hypervisor, dir: cgroups}
	network := &countingNetwork{fakeNetwork: newFakeNetwork(t), rx: 1000, tx: 200}
	rig.driver.network = network
	rig.manager.UsageInterval = time.Minute

	r, err := rig.manager.Create(bg, run.CreateRequest{
		Image:   GoldenImage,
		Network: run.NetworkOpen,
		Limits:  &run.Limits{MemoryMB: 256, CPUs: 1},
	})
	must(t, err)
	name := containerName(r.ID)
	cgDir := filepath.Join(cgroups, name)
	must(t, os.MkdirAll(cgDir, 0o755))
	setCPU := func(usec int64) {
		must(t, os.WriteFile(filepath.Join(cgDir, "cpu.stat"), []byte(fmt.Sprintf("usage_usec %d\n", usec)), 0o600))
	}
	assertUsage := func(step string, wantCPU float64, wantRx, wantTx int64) {
		t.Helper()
		view, err := rig.manager.Get(r.ID)
		must(t, err)
		if view.Usage.CPUSeconds == nil || math.Abs(*view.Usage.CPUSeconds-wantCPU) > 1e-6 {
			t.Fatalf("%s: cpuSeconds = %v, want %v", step, view.Usage.CPUSeconds, wantCPU)
		}
		if view.Usage.RxBytes == nil || *view.Usage.RxBytes != wantRx {
			t.Fatalf("%s: rxBytes = %v, want %d", step, view.Usage.RxBytes, wantRx)
		}
		if view.Usage.TxBytes == nil || *view.Usage.TxBytes != wantTx {
			t.Fatalf("%s: txBytes = %v, want %d", step, view.Usage.TxBytes, wantTx)
		}
	}

	// Stretch 1: 1.0s CPU, 1000 rx, 200 tx -> paused stop.
	setCPU(1_000_000)
	_, err = rig.manager.Stop(bg, r.ID)
	must(t, err)
	assertUsage("after stop 1", 1.0, 1000, 200)

	// Paused resume 1 (same VM, cumulative counters keep growing from 1.0s/1000/200).
	res1, err := rig.manager.Resume(bg, r.ID, 0)
	must(t, err)
	if res1.ResumedFrom != run.ResumedFromPaused {
		t.Fatalf("resume 1 from %q, want paused", res1.ResumedFrom)
	}
	setCPU(1_500_000)
	network.mu.Lock()
	network.rx, network.tx = 1400, 350
	network.mu.Unlock()
	rig.manager.SampleUsage(bg)
	assertUsage("after paused resume 1", 1.5, 1400, 350)

	// Paused stop 2 + paused resume 2.
	_, err = rig.manager.Stop(bg, r.ID)
	must(t, err)
	assertUsage("after stop 2", 1.5, 1400, 350)

	res2, err := rig.manager.Resume(bg, r.ID, 0)
	must(t, err)
	if res2.ResumedFrom != run.ResumedFromPaused {
		t.Fatalf("resume 2 from %q, want paused", res2.ResumedFrom)
	}
	setCPU(2_250_000)
	network.mu.Lock()
	network.rx, network.tx = 2000, 500
	network.mu.Unlock()
	rig.manager.SampleUsage(bg)
	assertUsage("after paused resume 2", 2.25, 2000, 500)

	// Stop 3 + evict paused VM -> new VM restored from memory starts counters at 0.
	_, err = rig.manager.Stop(bg, r.ID)
	must(t, err)
	evicted, err := rig.driver.EvictPaused(bg, r.ID)
	must(t, err)
	if !evicted {
		t.Fatal("expected paused VM evicted")
	}
	setCPU(400_000)
	network.mu.Lock()
	network.rx, network.tx = 100, 50
	network.mu.Unlock()
	res3, err := rig.manager.Resume(bg, r.ID, 0)
	must(t, err)
	if res3.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("resume 3 from %q, want memory", res3.ResumedFrom)
	}
	rig.manager.SampleUsage(bg)
	assertUsage("after memory resume 3", 2.65, 2100, 550)
}

// Regression test (Opus 5.5 review #2): if the memory image is still mounted
// in the VM's jail after seal, the error is NOT shadowed — the image is
// rejected and the VM is NOT kept paused.
func TestPausedGraceRefusesToKeepVMIfStillMountedAfterSeal(t *testing.T) {
	rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
	// Leave the fake mount visible in the VM's jail even after unbind.
	origMounts := rig.driver.images.mounts
	rig.driver.images.mounts = mountOps{
		bind: origMounts.bind,
		unbind: func(target string) error {
			// Remove the symlink on the host, but do NOT clear hypervisor's
			// jail mount view so current.machine.HasMount(target) stays true.
			return os.Remove(target)
		},
	}

	r, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)
	m := rig.hypervisor.machine(containerName(r.ID))

	_, err = rig.manager.Stop(bg, r.ID)
	must(t, err)
	mv := memoryView(t, rig.manager, r.ID)
	if mv.State != run.MemoryFailed || mv.Paused || !strings.Contains(mv.Error, "still mounted in the VM's jail") {
		t.Fatalf("expected failed+!paused with mount error, got %+v", mv)
	}
	if rig.driver.HasPaused(r.ID) || !m.isDead() {
		t.Fatalf("VM must not stay paused when image remained mounted in jail (paused=%t dead=%t)", rig.driver.HasPaused(r.ID), m.isDead())
	}
}

// Regression test (Opus 5.5 review #3): --vm-max-runs cannot be exceeded by
// one while a paused VM is in the middle of ResumePaused (vm.resume + clock
// handshake).
func TestPausedGraceMaxRunsHeldDuringResumeHandshake(t *testing.T) {
	rig, _, _ := newPausedRig(t, 5*time.Minute, 8192)
	rig.driver.MaxRuns = 1

	inHandshake := make(chan struct{})
	releaseHandshake := make(chan struct{})
	r1, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}})
	must(t, err)
	m1 := rig.hypervisor.machine(containerName(r1.ID))
	_, err = rig.manager.Stop(bg, r1.ID)
	must(t, err)

	m1.mu.Lock()
	m1.restoredOp = func(int64, []byte) (guest.RestoredResult, error) {
		close(inHandshake)
		<-releaseHandshake
		return guest.RestoredResult{VMGenIDSeen: false, Reseeded: true, ClockNs: time.Now().UnixNano()}, nil
	}
	m1.mu.Unlock()

	type result struct {
		run *run.Run
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		res, err := rig.manager.Resume(bg, r1.ID, 0)
		resCh <- result{res, err}
	}()

	<-inHandshake
	// While r1 is mid-handshake (popped from d.paused, not yet in d.machines),
	// a concurrent Create MUST be refused with ErrAtCapacity.
	if _, err := rig.manager.Create(bg, run.CreateRequest{Image: GoldenImage, Limits: &run.Limits{MemoryMB: 256, CPUs: 1}}); !errors.Is(err, run.ErrAtCapacity) {
		close(releaseHandshake)
		t.Fatalf("concurrent Create during ResumePaused handshake = %v, want ErrAtCapacity", err)
	}

	close(releaseHandshake)
	got := <-resCh
	must(t, got.err)
	if got.run.ResumedFrom != run.ResumedFromPaused {
		t.Fatalf("r1 ResumedFrom = %q, want %q", got.run.ResumedFrom, run.ResumedFromPaused)
	}
}

// spyEgressPool is a minimal run.EgressProxy fake for verifying proxy lifetime
// across paused stop/resume and eviction.
type spyEgressPool struct {
	driver    *Driver
	gateway   string
	onStart   func(runID string)
	onClose   func(runID string)
	mu        sync.Mutex
	listeners map[string]net.Listener
}

func (s *spyEgressPool) OpenFor(runID string, _ []string) (string, error) {
	if s.onStart != nil {
		s.onStart(runID)
	}
	host := s.gateway
	if host == "" {
		host = "10.209.0.1"
	}
	port := "7443"
	if s.driver != nil && s.driver.network != nil {
		ln, err := s.driver.ProxyListener(runID)
		if err != nil {
			return "", err
		}
		_, p, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			return "", err
		}
		port = p
		s.mu.Lock()
		if s.listeners == nil {
			s.listeners = map[string]net.Listener{}
		}
		s.listeners[runID] = ln
		s.mu.Unlock()
	}
	return "http://user:pass@" + host + ":" + port, nil
}

func (s *spyEgressPool) Close(runID string) {
	s.mu.Lock()
	ln := s.listeners[runID]
	delete(s.listeners, runID)
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if s.onClose != nil {
		s.onClose(runID)
	}
}
