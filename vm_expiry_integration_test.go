//go:build vmintegration

package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/vm"
)

func TestVMExpiryStopsAndPreservesDisk(t *testing.T) {
	if os.Getuid() != 0 {
		t.Fatal("the vm suite needs root (zfs, /dev/kvm)")
	}
	config := vmTestConfig(t)
	manager, _, _, _ := newVMManager(t, config, t.TempDir())
	baseline := poolListing(t, config.Pool)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	created, err := manager.Create(ctx, run.CreateRequest{
		Image:    vm.GoldenImage,
		Network:  "none",
		TTLSec:   30,
		OnExpire: "stop",
		Limits:   &run.Limits{CPUs: 1, MemoryMB: 512},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Destroy(context.Background(), created.ID); err != nil && !errors.Is(err, run.ErrNotFound) {
			t.Errorf("destroy sandbox during cleanup: %v", err)
		}
	})
	if result := vmRun(t, manager, created.ID, "printf 'expiry-disk-marker' > /work/expiry-marker && sync", "", nil, 15*time.Second); result.code != 0 || result.timedOut {
		t.Fatalf("write marker: %+v", result)
	}

	manager.StartReaper(ctx, time.Second)
	deadline := time.Now().Add(90 * time.Second)
	for {
		current, err := manager.Get(created.ID)
		if err != nil {
			t.Fatal(err)
		}
		if current.State == run.StateStopped {
			t.Log("daemon stopped the VM at expiry without a Cloud controller")
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run did not stop at expiry: %s", current.State)
		}
		time.Sleep(250 * time.Millisecond)
	}

	if _, err := manager.Resume(ctx, created.ID, 120); err != nil {
		t.Fatal(err)
	}
	result := vmRun(t, manager, created.ID, "cat /work/expiry-marker", "", nil, 15*time.Second)
	if result.code != 0 || result.timedOut || result.stdout != "expiry-disk-marker" {
		t.Fatalf("marker after resume: %+v", result)
	}
	if err := manager.Destroy(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if got := poolListing(t, config.Pool); !slices.Equal(got, baseline) {
		t.Fatalf("pool after destroy: %v, before: %v", got, baseline)
	}
	if pids := hypervisorProcesses(t, config.RunDir); len(pids) != 0 {
		t.Fatalf("hypervisors after destroy: %v", pids)
	}
}
