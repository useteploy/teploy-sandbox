package run

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The hardening every run gets, and the two knobs the daemon can turn.
func TestCreateArgsHardening(t *testing.T) {
	spec := CreateSpec{Name: "r1", Image: "img", MemoryMB: 1024, CPUs: 1, Pids: 256, Network: NetworkNone}
	args := strings.Join((&DockerRuntime{}).createArgs(spec), " ")
	for _, want := range []string{
		"--security-opt no-new-privileges", "--memory 1024m", "--cpus 1", "--pids-limit 256", "--init",
		"--cap-drop NET_RAW", "--cap-drop MKNOD", "--cap-drop AUDIT_WRITE", "--network none",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %q in %q", want, args)
		}
	}
	if strings.Contains(args, "--runtime") || strings.Contains(args, "--shm-size") {
		t.Errorf("unset knobs must not appear: %q", args)
	}
	// Never the app network, never privileged.
	for _, bad := range []string{"--privileged", "--network host", "--network teploy"} {
		if strings.Contains(args, bad) {
			t.Errorf("%q must never appear: %q", bad, args)
		}
	}

	gv := strings.Join((&DockerRuntime{Runtime: "runsc", ShmMB: 512}).createArgs(spec), " ")
	if !strings.Contains(gv, "--annotation dev.gvisor.flag.overlay2=none") {
		t.Fatalf("gVisor snapshots require visible rootfs writes: %q", gv)
	}
	if strings.Contains(args, "--annotation") {
		t.Fatalf("gVisor override must not affect other runtimes: %q", args)
	}
	if !strings.Contains(gv, "--runtime runsc") || !strings.Contains(gv, "--shm-size 512m") {
		t.Errorf("runtime and shm knobs not applied: %q", gv)
	}
}

// A timed-out exec must be scoped to its own process tree. The timeout is
// enforced INSIDE the container by coreutils `timeout` watching only the
// command it spawned — the cleanup that used to run here signalled every
// process in the container (`kill -9 -1`), which under gVisor reaches the
// container's init and stops the whole run.
func TestExecArgsScopedTimeout(t *testing.T) {
	args := (&DockerRuntime{}).execArgs("cid", "/work", "pnpm test", 120*time.Second)
	joined := strings.Join(args, "\x00")
	if !strings.Contains(joined, "timeout -k 5 \"$0\" \"$@\"") {
		t.Errorf("in-container timeout wrapper missing: %q", args)
	}
	// $0 carries the duration; $@ the command — nothing re-quoted.
	if !strings.Contains(joined, "\x00120\x00") || !strings.Contains(joined, "\x00pnpm test") {
		t.Errorf("duration or command not carried by argv: %q", args)
	}
	if strings.Contains(joined, "kill -9 -1") {
		t.Errorf("a container-wide kill must never appear: %q", args)
	}

	// No timeout declared: the plain exec, no wrapper.
	plain := (&DockerRuntime{}).execArgs("cid", "/work", "ls", 0)
	want := []string{"exec", "--workdir", "/work", "cid", "sh", "-c", "ls"}
	if strings.Join(plain, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("untimed exec must stay unwrapped: %q", plain)
	}
}

// TestClassifyExitWatchdogCodes is the sandbox-02 regression: the in-container
// watchdog's death exits (124 TERM / 137 KILL) surfaced as ordinary exit
// codes and a timed-out exec was reported timedOut=false. Only classify them
// as timeouts when a timeout was actually configured.
func TestClassifyExitWatchdogCodes(t *testing.T) {
	for _, tc := range []struct {
		code    int
		timeout time.Duration
		wantOut bool
	}{
		{124, 30 * time.Second, true}, // watchdog TERM at the deadline
		{137, 30 * time.Second, true}, // watchdog KILL after the grace
		{124, 0, false},               // user command exiting 124, no watchdog armed
		{137, 0, false},
		{3, 30 * time.Second, false}, // an ordinary command exit
		{0, 30 * time.Second, false},
	} {
		if _, timedOut := classifyExit(tc.code, tc.timeout); timedOut != tc.wantOut {
			t.Errorf("classifyExit(%d, %s) timedOut=%t, want %t", tc.code, tc.timeout, timedOut, tc.wantOut)
		}
	}
}

// TestExecArgsFailClosedWithoutCoreutilsTimeout is the sandbox-03 regression:
// an image without coreutils timeout used to degrade a timed exec to an
// UNBOUNDED one — the deadline silently dropped. It must fail closed: the
// else branch refuses to run and exits nonzero with a clear message.
func TestExecArgsFailClosedWithoutCoreutilsTimeout(t *testing.T) {
	args := (&DockerRuntime{}).execArgs("cid", "/work", "ls", 5*time.Second)
	joined := strings.Join(args, "\x00")
	if strings.Contains(joined, `else exec "$@"`) {
		t.Errorf("a missing timeout tool must not degrade to an unbounded exec: %q", args)
	}
	if !strings.Contains(joined, "exit 127") || !strings.Contains(joined, "refusing an unbounded exec") {
		t.Errorf("the no-timeout branch must exit nonzero with a clear message: %q", args)
	}
}

// The exec's env rides an --env-file (before the container id): values
// never appear in argv, and never enter the docker CLI's own environment,
// where a caller-named DOCKER_HOST or LD_PRELOAD would steer the CLI.
func TestExecArgsForwardEnvThroughAnEnvFile(t *testing.T) {
	args := (&DockerRuntime{}).execArgs("cid", "/work", "true", 0, "/tmp/sandbox-exec-env-1")
	want := []string{"exec", "--workdir", "/work", "--env-file", "/tmp/sandbox-exec-env-1", "cid", "sh", "-c", "true"}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv: %q, want %q", args, want)
	}
	if got := execEnvFile(map[string]string{"PREVIEW_URL": "http://a b'c.example/", "A_FIRST": "1"}); got != "A_FIRST=1\nPREVIEW_URL=http://a b'c.example/\n" {
		t.Fatalf("env file: %q", got)
	}
	file, err := writeExecEnvFile(map[string]string{"X": "y"})
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file)
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("env file must be private: %v %v", info.Mode(), err)
	}
}

func TestValidateExecEnv(t *testing.T) {
	if err := ValidateExecEnv(map[string]string{"PREVIEW_URL": "x", "_a1": ""}); err != nil {
		t.Fatalf("valid env refused: %v", err)
	}
	if err := ValidateExecEnv(nil); err != nil {
		t.Fatalf("absent env refused: %v", err)
	}
	many := map[string]string{}
	for i := 0; i < 65; i++ {
		many[fmt.Sprintf("V%d", i)] = "x"
	}
	for _, bad := range []map[string]string{{"9A": "x"}, {"A=B": "x"}, {"A": "a\x00b"}, {"A": "line\nbreak"}, {"A": "cr\rhere"}, many} {
		if err := ValidateExecEnv(bad); err == nil || !errors.Is(err, ErrBadRequest) {
			t.Fatalf("%v: want ErrBadRequest, got %v", bad, err)
		}
	}
}

// Root and the non-root sandbox user get the same hardening: the run user
// keeps no-new-privileges (no setuid path to root) and does not get
// AUDIT_WRITE back — the sandbox images no longer ship sudo.
func TestCreateArgsUser(t *testing.T) {
	base := CreateSpec{Name: "r1", Image: "img", MemoryMB: 1024, CPUs: 1, Pids: 256, Network: NetworkNone}
	for _, user := range []string{"", RootUser} {
		spec := base
		spec.User = user
		args := strings.Join((&DockerRuntime{}).createArgs(spec), " ")
		for _, want := range []string{"--user 0:0", "--security-opt no-new-privileges", "--cap-drop AUDIT_WRITE"} {
			if !strings.Contains(args, want) {
				t.Errorf("user %q: missing %q in %q", user, want, args)
			}
		}
	}

	spec := base
	spec.User = "ship"
	args := strings.Join((&DockerRuntime{}).createArgs(spec), " ")
	for _, want := range []string{"--user ship", "--security-opt no-new-privileges", "--cap-drop NET_RAW", "--cap-drop MKNOD", "--cap-drop AUDIT_WRITE", "--init", "--network none"} {
		if !strings.Contains(args, want) {
			t.Errorf("non-root: missing %q in %q", want, args)
		}
	}
	for _, bad := range []string{"--user 0:0", "--privileged", "--cap-add"} {
		if strings.Contains(args, bad) {
			t.Errorf("non-root: %q must not appear: %q", bad, args)
		}
	}
	// The init's mkdir cannot be fatal: a non-root init may not be allowed
	// to create the workdir, and the ownership pass (as root) does it.
	if !strings.Contains(args, "mkdir -p /work 2>/dev/null; exec sleep infinity") {
		t.Errorf("non-root init must tolerate a missing workdir: %q", args)
	}
}

// The ownership pass is the one exec that must run as root, and it always
// covers the workdir; a warm mount elsewhere is added, never substituted.
func TestOwnershipArgs(t *testing.T) {
	args := ownershipArgs("cid", "ship", "")
	want := []string{"exec", "--user", "0:0", "cid", "sh", "-c", ownershipScript, "sh", "ship", WorkDir}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("ownership args: %q", args)
	}
	if got := ownershipArgs("cid", "ship", WorkDir); len(got) != len(want) {
		t.Fatalf("the workdir must not be walked twice: %q", got)
	}
	if got := ownershipArgs("cid", "ship", "/cache"); got[len(got)-1] != "/cache" || got[len(got)-2] != WorkDir {
		t.Fatalf("a warm mount outside the workdir must be added: %q", got)
	}
}
