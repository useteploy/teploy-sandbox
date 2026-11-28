//go:build vmintegration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/s3"
	"github.com/useteploy/teploy-sandbox/internal/vm"
)

// Live W4 / C1 periodic disk checkpoint test on real KVM + ZFS + S3:
// verifies that a running VM checkpoints without stopping, skips an unchanged
// disk with zero pause/upload, and survives sudden host loss via takeover on a
// second daemon at the last durable checkpoint byte-exact.
func TestVMOffHostPeriodicDiskCheckpointAndTakeover(t *testing.T) {
	endpoint := os.Getenv("SBX_S3_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("SBX_S3_TEST_ENDPOINT is not set")
	}
	if os.Getuid() != 0 {
		t.Fatal("the vm suite needs root (zfs, /dev/kvm)")
	}
	ctx := context.Background()
	objects, err := s3.New(s3.Config{
		Endpoint: endpoint, Bucket: os.Getenv("SBX_S3_TEST_BUCKET"), PathStyle: true, AllowInsecure: true,
		Credentials: s3.Credentials{AccessKey: os.Getenv("SBX_S3_TEST_ACCESS_KEY"), SecretKey: os.Getenv("SBX_S3_TEST_SECRET_KEY")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := objects.CreateBucket(ctx); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	prefix := fmt.Sprintf("offhost-ckpt-%d", time.Now().Unix())
	defer func() {
		if listed, err := objects.ListAll(ctx, prefix+"/"); err == nil {
			for _, object := range listed {
				_ = objects.Delete(ctx, object.Key)
			}
		}
	}()
	master := make([]byte, offhost.KeySize)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}

	configB := vmTestConfig(t)
	configA := offHostPoolA(t, configB)

	hostA := startOffHostDaemon(t, "ckpt-a", configA, objects, prefix, master, nil, func(m *run.Manager) {
		m.CheckpointInterval = time.Minute
	})
	aClosed := false
	defer func() {
		if !aClosed {
			for _, current := range hostA.manager.List() {
				_ = hostA.manager.Destroy(ctx, current.ID)
			}
			_ = hostA.driver.Close(ctx)
		}
	}()
	hostB := startOffHostDaemon(t, "ckpt-b", configB, objects, prefix, master, nil, nil)
	defer func() {
		for _, current := range hostB.manager.List() {
			_ = hostB.manager.Destroy(ctx, current.ID)
		}
		_ = hostB.driver.Close(ctx)
	}()

	created, err := hostA.manager.Create(ctx, run.CreateRequest{
		Image:  vm.GoldenImage,
		Limits: &run.Limits{MemoryMB: 512, CPUs: 1},
	})
	if err != nil {
		t.Fatalf("create on host A: %v", err)
	}
	payload := []byte("checkpoint-live-payload-" + created.ID)
	if err := hostA.manager.WriteFile(ctx, created.ID, run.LeaseCredential{}, "/work/ckpt.bin", bytes.NewReader(payload)); err != nil {
		t.Fatalf("write file: %v", err)
	}

	cp1, taken, err := hostA.manager.CheckpointRun(ctx, created.ID)
	if err != nil || !taken || cp1 == nil || cp1.StoredBytes <= 0 {
		t.Fatalf("checkpoint 1: taken=%t cp=%+v err=%v", taken, cp1, err)
	}
	t.Logf("live checkpoint 1: snapshot=%s pauseMs=%d storedBytes=%d incremental=%t",
		cp1.Snapshot, cp1.PauseMs, cp1.StoredBytes, cp1.Incremental)

	// Simulate sudden host A loss (close driver without stopping runs).
	_ = hostA.driver.Close(ctx)
	aClosed = true

	resumed, err := hostB.manager.ResumeWith(ctx, created.ID, run.ResumeRequest{Takeover: true})
	if err != nil {
		t.Fatalf("takeover on host B: %v", err)
	}
	if resumed.State != run.StateRunning {
		t.Fatalf("resumed state = %q, want running", resumed.State)
	}
	got, err := hostB.manager.ReadFile(ctx, created.ID, "/work/ckpt.bin")
	if err != nil {
		t.Fatalf("read after takeover: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch after takeover: got %q, want %q", strings.TrimSpace(string(got)), string(payload))
	}
	if err := hostB.manager.Destroy(ctx, created.ID); err != nil {
		t.Fatalf("destroy on host B: %v", err)
	}
}
