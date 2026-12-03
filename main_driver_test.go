package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestServeRefusesAnUnknownDriver(t *testing.T) {
	err := serve([]string{"--driver", "firecracker", "--token-file", filepath.Join(t.TempDir(), "token")})
	if err == nil || !strings.Contains(err.Error(), `must be "docker" or "vm"`) {
		t.Fatalf("got %v", err)
	}
}

// A host that cannot run VMs must refuse to start under --driver vm, and
// say what is missing, rather than start and fail every create.
func TestServeWithTheVMDriverRefusesAHostThatCannotRunVMs(t *testing.T) {
	dir := t.TempDir()
	missingHypervisor := filepath.Join(dir, "no-such-hypervisor")
	missingKernel := filepath.Join(dir, "no-such-kernel")
	err := serve([]string{
		"--driver", "vm",
		"--token-file", filepath.Join(dir, "token", "token"),
		"--state-dir", filepath.Join(dir, "state"),
		"--vm-run-dir", filepath.Join(dir, "run"),
		"--vm-hypervisor", missingHypervisor,
		"--vm-kernel", missingKernel,
		"--vm-pool", "teploy-test-pool-that-does-not-exist",
	})
	if err == nil {
		t.Fatal("serve started")
	}
	for _, want := range []string{"the vm driver cannot start; missing:", missingHypervisor, missingKernel} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %q: %v", want, err)
		}
	}
}

func TestServeStopGraceFlags(t *testing.T) {
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "negative",
			args: []string{"--driver", "vm", "--vm-memory-snapshots", "--vm-stop-grace", "-1s", "--token-file", token},
			want: "vm-stop-grace must not be negative",
		},
		{
			name: "docker driver",
			args: []string{"--driver", "docker", "--vm-stop-grace", "5m", "--token-file", token},
			want: "vm-stop-grace: paused grace is the vm driver's",
		},
		{
			name: "without memory snapshots",
			args: []string{"--driver", "vm", "--vm-stop-grace", "5m", "--token-file", token},
			want: "vm-stop-grace requires --vm-memory-snapshots",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := serve(tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestServeCheckpointIntervalFlags(t *testing.T) {
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "negative",
			args: []string{"--driver", "vm", "--checkpoint-interval", "-1s", "--token-file", token},
			want: "checkpoint-interval must not be negative",
		},
		{
			name: "docker driver",
			args: []string{"--driver", "docker", "--checkpoint-interval", "2m", "--token-file", token},
			want: "checkpoint-interval: periodic disk checkpoints are the vm driver's",
		},
		{
			name: "below minimum",
			args: []string{"--driver", "vm", "--checkpoint-interval", "30s", "--token-file", token},
			want: "checkpoint-interval must be at least",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := serve(tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestServeMemoryCheckpointMinFlags(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "zero_or_negative",
			args: []string{"--driver", "vm", "--vm-memory-checkpoint-min", "0s"},
			want: "vm-memory-checkpoint-min",
		},
		{
			name: "docker_driver",
			args: []string{"--driver", "docker", "--vm-memory-checkpoint-min", "5m"},
			want: "vm-memory-checkpoint-min",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := serve(tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("serve(%v) = %v, want error containing %q", tc.args, err, tc.want)
			}
		})
	}
}
