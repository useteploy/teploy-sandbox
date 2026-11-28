package vm

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/guest"
	"github.com/useteploy/teploy-sandbox/internal/run"
)

// Paused grace (M2, design §2.1(c)): after saving a stopped run's disk
// snapshot and encrypted memory image, keep the VM paused in place for up to
// --vm-stop-grace while host MemAvailable stays above the shared headroom
// floor (--vm-warm-headroom-mb).
//
// A resume within the grace calls vm.resume and steps the guest's wall clock,
// keeping the VM's network slot, IP, MAC, and TCP connections. Because the
// stop has already written the immutable disk snapshot and sealed memory image,
// any paused VM can be evicted LRU at any moment under memory pressure,
// capacity demand, grace expiry, destroy, or remote supersede without losing
// data — the next resume simply falls through to the memory image (or disk).

var _ run.PausedKeeper = (*Driver)(nil)

type pausedInstance struct {
	runID       string
	containerID string
	snapshotRef string
	inst        *instance
	pausedAt    time.Time
	// done is closed when this pausedInstance is removed from d.paused so its
	// watchPaused goroutine exits immediately on resume or eviction.
	done chan struct{}
}

// SetStopGrace configures the paused-grace duration (0 disables paused grace).
func (d *Driver) SetStopGrace(grace time.Duration) {
	d.mu.Lock()
	d.stopGrace = max(grace, 0)
	d.mu.Unlock()
}

// StopGrace reports the configured paused-grace duration (0 = disabled).
func (d *Driver) StopGrace() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stopGrace
}

// SetPausedEvictHook registers the manager callback invoked outside Driver.mu
// whenever a paused VM is evicted or torn down, so its egress proxy is closed
// and its registry paused flag cleared.
func (d *Driver) SetPausedEvictHook(fn func(runID string)) {
	d.mu.Lock()
	d.onPausedEvicted = fn
	d.mu.Unlock()
}

// HasPaused reports whether runID currently holds a live paused VM in grace.
func (d *Driver) HasPaused(runID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.paused[runID]
	return ok
}

// PausedCount reports how many stopped runs currently hold paused VMs in grace.
func (d *Driver) PausedCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.paused)
}

func (d *Driver) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

// stopHeadroomMB is the host MemAvailable floor shared with the warm pool
// (--vm-warm-headroom-mb).
func (d *Driver) stopHeadroomMB() int {
	return d.warm.withDefaults().HeadroomMB
}

func (d *Driver) memAvailableMB() (int, error) {
	if d.hostMemory != nil {
		return d.hostMemory()
	}
	return hostMemAvailableMB()
}

func (d *Driver) notifyPausedEvicted(runID string) {
	d.mu.Lock()
	fn := d.onPausedEvicted
	d.mu.Unlock()
	if fn != nil {
		fn(runID)
	}
}

// waitEvicting waits until any in-flight eviction of runID's paused VM has
// completely removed its process, volume, network namespace, and egress proxy.
func (d *Driver) waitEvicting(ctx context.Context, runID string) error {
	for {
		d.mu.Lock()
		done := d.evicting[runID]
		d.mu.Unlock()
		if done == nil {
			return nil
		}
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// finishEvictPaused tears down p (which has already been removed from d.paused
// and registered in d.evicting[p.runID]) and signals completion. When
// releaseCreating is true, the caller incremented d.creating while holding the
// slot across ResumePaused and it is released as the eviction finishes.
func (d *Driver) finishEvictPaused(ctx context.Context, p *pausedInstance, done chan struct{}, releaseCreating bool, why string) error {
	defer func() {
		d.notifyPausedEvicted(p.runID)
		d.mu.Lock()
		if releaseCreating {
			d.creating--
		}
		if d.evicting[p.runID] == done {
			delete(d.evicting, p.runID)
		}
		d.mu.Unlock()
		close(done)
	}()
	discardCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	err := d.discard(discardCtx, p.containerID, p.inst.machine, p.inst.network)
	if err != nil {
		d.log.Warn("evicting paused VM left cleanup error", "run", p.runID, "name", p.containerID, "why", why, "error", err)
	} else {
		d.log.Info("paused VM evicted", "run", p.runID, "name", p.containerID, "why", why, "memoryMb", p.inst.memoryMB)
	}
	return err
}

// evictOldestPaused pops and tears down the least-recently-paused VM (excluding
// excludeRunID, if non-empty). Returns (runID, expectedFreedMB, true) if one
// was evicted.
func (d *Driver) evictOldestPaused(ctx context.Context, excludeRunID, why string) (string, int, bool) {
	d.mu.Lock()
	var oldest *pausedInstance
	for id, p := range d.paused {
		if id == excludeRunID {
			continue
		}
		if oldest == nil || p.pausedAt.Before(oldest.pausedAt) || (p.pausedAt.Equal(oldest.pausedAt) && id < oldest.runID) {
			oldest = p
		}
	}
	if oldest == nil {
		d.mu.Unlock()
		return "", 0, false
	}
	delete(d.paused, oldest.runID)
	close(oldest.done)
	if d.evicting == nil {
		d.evicting = map[string]chan struct{}{}
	}
	done := make(chan struct{})
	d.evicting[oldest.runID] = done
	d.mu.Unlock()

	_ = d.finishEvictPaused(ctx, oldest, done, false, why)
	return oldest.runID, MemoryLimitMB(oldest.inst.memoryMB), true
}

// makePausedRoom evicts LRU paused VMs as needed so an incoming VM (or a newly
// stopped VM staying paused) has a MaxRuns slot and host MemAvailable above
// floor + needMemMB.
func (d *Driver) makePausedRoom(ctx context.Context, excludeRunID string, needMemMB int, needSlot bool, why string) {
	if d.StopGrace() <= 0 {
		return
	}
	// 1. Ensure a --vm-max-runs slot is free when requested.
	if needSlot && d.MaxRuns > 0 {
		for {
			d.mu.Lock()
			over := len(d.machines)+len(d.paused)+d.creating >= d.MaxRuns && len(d.paused) > 0
			d.mu.Unlock()
			if !over {
				break
			}
			if _, _, ok := d.evictOldestPaused(ctx, excludeRunID, why); !ok {
				break
			}
		}
	}
	// 2. Ensure host MemAvailable stays above floor + needMemMB.
	floor := d.stopHeadroomMB()
	target := floor + max(needMemMB, 0)
	if target <= 0 {
		return
	}
	avail, err := d.memAvailableMB()
	if err != nil || avail >= target {
		return
	}
	freed := 0
	for avail+freed < target {
		before := avail
		_, gotMB, ok := d.evictOldestPaused(ctx, excludeRunID, why)
		if !ok {
			return
		}
		after, rErr := d.memAvailableMB()
		if rErr != nil {
			return
		}
		if after > before {
			avail = after
			freed = 0
		} else {
			// If the host memory reading has not moved yet (or is a static
			// test stub), count what the evicted VM's cgroup held.
			avail = after
			freed += gotMB
		}
	}
}

// canKeepPaused checks whether host MemAvailable permits holding a newly
// stopped VM paused in grace, evicting older LRU paused VMs first if needed.
func (d *Driver) canKeepPaused(ctx context.Context, runID string) bool {
	if d.StopGrace() <= 0 {
		return false
	}
	floor := d.stopHeadroomMB()
	avail, err := d.memAvailableMB()
	if err != nil {
		d.log.Warn("cannot read host MemAvailable; not holding stopped VM paused", "run", runID, "error", err)
		return false
	}
	if avail >= floor {
		return true
	}
	// Try evicting older LRU paused VMs to restore host headroom.
	d.makePausedRoom(ctx, runID, 0, false, "making memory room for newly stopped paused VM")
	avail, err = d.memAvailableMB()
	if err != nil {
		return false
	}
	return avail >= floor
}

// watchPaused cleans up a paused VM immediately if its hypervisor process
// exits unexpectedly while paused in grace.
func (d *Driver) watchPaused(p *pausedInstance) {
	select {
	case <-p.inst.machine.Exited():
	case <-p.done:
		return
	}
	d.mu.Lock()
	if d.paused[p.runID] != p {
		d.mu.Unlock()
		return
	}
	delete(d.paused, p.runID)
	close(p.done)
	if d.evicting == nil {
		d.evicting = map[string]chan struct{}{}
	}
	done := make(chan struct{})
	d.evicting[p.runID] = done
	d.mu.Unlock()

	_ = d.finishEvictPaused(context.Background(), p, done, false, "paused VM exited during grace")
}

// SaveMemoryAndPause is run.PausedKeeper.SaveMemoryAndPause.
func (d *Driver) SaveMemoryAndPause(ctx context.Context, runID, containerID, snapshotRef string) (*run.MemoryImage, bool, string, error) {
	record, paused, _, note, err := d.saveMemory(ctx, runID, containerID, snapshotRef, d.StopGrace() > 0)
	return record, paused, note, err
}

// ResumePaused is run.PausedKeeper.ResumePaused: resumes runID's paused VM in
// place if one is alive for snapshotRef, stepping its wall clock without
// changing its slot, IP, or MAC. On any failure it tears down the paused VM
// cleanly and returns ok=false so the manager falls back to memory/disk resume.
func (d *Driver) ResumePaused(ctx context.Context, runID, snapshotRef string) (string, bool, error) {
	if err := d.waitEvicting(ctx, runID); err != nil {
		return "", false, err
	}
	d.mu.Lock()
	p, ok := d.paused[runID]
	if !ok {
		d.mu.Unlock()
		return "", false, nil
	}
	delete(d.paused, runID)
	close(p.done)
	// Keep the VM's MaxRuns slot accounted for while it transitions from
	// d.paused to d.machines (or through eviction), so concurrent admits cannot
	// exceed --vm-max-runs during vm.resume and the clock handshake.
	d.creating++
	if d.evicting == nil {
		d.evicting = map[string]chan struct{}{}
	}
	// Reserve an eviction barrier while we verify/resume so any concurrent
	// EvictPaused waits for us to decide.
	done := make(chan struct{})
	d.evicting[runID] = done
	d.mu.Unlock()

	alive := true
	select {
	case <-p.inst.machine.Exited():
		alive = false
	default:
	}
	if !alive || p.snapshotRef != snapshotRef {
		why := "paused VM exited before resume"
		if alive {
			why = "paused VM snapshot is stale"
		}
		_ = d.finishEvictPaused(ctx, p, done, true, why)
		return "", false, nil
	}

	began := time.Now()
	resumeCtx, cancel := context.WithTimeout(ctx, pauseTimeout)
	err := p.inst.machine.Resume(resumeCtx)
	cancel()
	if err == nil {
		err = d.resumePausedClock(ctx, p.inst.machine)
	}
	if err != nil {
		_ = d.finishEvictPaused(ctx, p, done, true, "paused resume failed: "+err.Error())
		return "", false, fmt.Errorf("resume paused vm %s: %w", p.containerID, err)
	}

	d.mu.Lock()
	d.machines[p.containerID] = p.inst
	d.creating--
	if d.evicting[runID] == done {
		delete(d.evicting, runID)
	}
	d.mu.Unlock()
	close(done)
	d.log.Info("vm resumed from paused grace", "name", p.containerID, "run", runID, "paused", time.Since(began).String())
	return p.containerID, true, nil
}

// resumePausedClock steps the guest's wall clock after a same-host pause/resume
// and verifies the guest agent is responsive. Unlike restoreClock (which runs
// after vm.restore / fork), VMGenID does NOT change on same-host vm.resume and
// is not required here.
func (d *Driver) resumePausedClock(ctx context.Context, machine Machine) error {
	ctx, cancel := context.WithTimeout(ctx, restoreHandshakeTimeout)
	defer cancel()
	entropy := make([]byte, guest.RestoredEntropyBytes)
	if _, err := rand.Read(entropy); err != nil {
		return err
	}
	sent := time.Now()
	result, err := machine.Agent().Restored(ctx, sent.UnixNano(), entropy)
	if err == nil {
		return clockStepped(result.ClockNs, sent, time.Now())
	}
	var agentErr *guest.Error
	if errors.As(err, &agentErr) && agentErr.Code == guest.CodeUnsupportedVersion {
		now := time.Now()
		script := fmt.Sprintf("%s\nset -eu\ndate -u -s @%d.%09d >/dev/null\ndate +%%s.%%N\n", restoreClockMark, now.Unix(), now.Nanosecond())
		var stdout, stderr strings.Builder
		code, timedOut, execErr := machine.Agent().Exec(ctx, script, "/", nil, restoreHandshakeTimeout, &stdout, &stderr)
		switch {
		case execErr != nil:
			return &vmUnreachable{fmt.Errorf("paused clock handshake: %w", execErr)}
		case timedOut:
			return errors.New("paused clock handshake: timed out")
		case code != 0:
			return fmt.Errorf("paused clock handshake: exit %d: %s", code, detailOf(stderr.String()))
		}
		clockNs, _, parseErr := parseClockAnswer(stdout.String())
		if parseErr != nil {
			return parseErr
		}
		return clockStepped(clockNs, now, time.Now())
	}
	return fmt.Errorf("paused clock handshake: %w", err)
}

// EvictPaused is run.PausedKeeper.EvictPaused.
func (d *Driver) EvictPaused(ctx context.Context, runID string) (bool, error) {
	if err := d.waitEvicting(ctx, runID); err != nil {
		return false, err
	}
	d.mu.Lock()
	p, ok := d.paused[runID]
	if !ok {
		d.mu.Unlock()
		return false, nil
	}
	delete(d.paused, runID)
	close(p.done)
	if d.evicting == nil {
		d.evicting = map[string]chan struct{}{}
	}
	done := make(chan struct{})
	d.evicting[runID] = done
	d.mu.Unlock()

	err := d.finishEvictPaused(ctx, p, done, false, "explicitly evicted")
	return true, err
}

// EvictExpiredOrPressuredPaused evicts every paused VM whose grace duration
// has elapsed, then evicts LRU paused VMs while host MemAvailable is below the
// shared headroom floor.
func (d *Driver) EvictExpiredOrPressuredPaused(ctx context.Context) []string {
	grace := d.StopGrace()
	if grace <= 0 {
		return nil
	}
	now := d.clock()
	var evicted []string

	// 1. Grace expiry.
	d.mu.Lock()
	type doomed struct {
		p    *pausedInstance
		done chan struct{}
	}
	var expired []doomed
	for id, p := range d.paused {
		if !now.Before(p.pausedAt.Add(grace)) {
			delete(d.paused, id)
			close(p.done)
			if d.evicting == nil {
				d.evicting = map[string]chan struct{}{}
			}
			done := make(chan struct{})
			d.evicting[id] = done
			expired = append(expired, doomed{p: p, done: done})
		}
	}
	d.mu.Unlock()
	for _, item := range expired {
		_ = d.finishEvictPaused(ctx, item.p, item.done, false, "stop grace expired")
		evicted = append(evicted, item.p.runID)
	}

	// 2. Host MemAvailable pressure (LRU).
	floor := d.stopHeadroomMB()
	if floor <= 0 {
		return evicted
	}
	avail, err := d.memAvailableMB()
	if err != nil || avail >= floor {
		return evicted
	}
	freed := 0
	for avail+freed < floor {
		before := avail
		id, gotMB, ok := d.evictOldestPaused(ctx, "", "host MemAvailable below headroom floor")
		if !ok {
			break
		}
		evicted = append(evicted, id)
		after, rErr := d.memAvailableMB()
		if rErr != nil {
			break
		}
		if after > before {
			avail = after
			freed = 0
		} else {
			avail = after
			freed += gotMB
		}
	}
	return evicted
}

// EvictAllPaused tears down every paused VM currently held in grace (shutdown).
func (d *Driver) EvictAllPaused(ctx context.Context) {
	for {
		if _, _, ok := d.evictOldestPaused(ctx, "", "daemon shutting down"); !ok {
			return
		}
	}
}
