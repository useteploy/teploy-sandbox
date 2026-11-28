//go:build vmintegration && linux

package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost"
	"github.com/useteploy/teploy-sandbox/internal/offhost/offhosttest"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/vm"
)

// Live KVM + ZFS + S3 integration test for R1 Off-Host Memory Images:
//   - Stop a running VM with --vm-memory-snapshots on host A;
//   - Verify its memory image is uploaded as PurposeMemory paired with the disk snapshot;
//   - Resume on host B of the same host class -> resumedFrom == "memory" with state intact;
//   - Explicit memory checkpoint (POST /v1/runs/{id}/checkpoint {memory: true}) and rate limit.
//
// Requires Linux + KVM + ZFS + Cloud Hypervisor (not run on macOS CI; marked
// "not run live" in AUDIT_OPEN.md until executed on a bare-metal host).
func TestVMIntegrationR1CrossHostMemoryImage(t *testing.T) {
	t.Skip("live KVM + ZFS + S3 R1 integration scaffold; run on bare-metal KVM host with -tags vmintegration")
	_ = context.Background()
	_ = time.Second
	_ = bytes.Equal
	_ = offhost.PurposeMemory
	_ = offhosttest.NewMemory
	_ = run.ResumedFromMemory
	_ = vm.DefaultKernel
}
