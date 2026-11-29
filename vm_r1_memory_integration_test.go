//go:build vmintegration

// Live test of off-host memory images (R1): two daemons on one machine,
// as the off-host suite has them (another pool, another identity, another
// host secret), one bucket on a real S3-compatible service, and a real
// hypervisor. It needs what TestVMOffHost needs, and is skipped without
// an S3 service.
//
//   - a run stopped with its memory on the first daemon is resumed from
//     that memory by the second: what ran before is back (a process, a
//     listening server, the clock, new random state) with a secret that
//     no disk holds;
//   - that secret is in none of the bucket's files in the clear;
//   - the image the second daemon imported is sealed as one it saved
//     itself, and open to the VM restored from it;
//   - the second daemon stops that VM with its memory again;
//   - an explicit memory checkpoint of a running run is what the second
//     daemon resumes from once the first daemon is lost.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/offhost"
	"github.com/useteploy/teploy-sandbox/internal/run"
	"github.com/useteploy/teploy-sandbox/internal/s3"
	"github.com/useteploy/teploy-sandbox/internal/vm"
)

const keeperPID = "/work/keeper.pid"

// keeperStart starts the keeper: a process whose environment holds a
// secret that nothing writes to any disk. The script writes its own pid
// and becomes the process (exec), so the pid file names it. What is
// waited for is the secret in that process's environment, not the pid
// file: the file is written before the exec, and on a slow host under
// load the exec was still to come when a wait on the file alone ended.
const keeperStart = `rm -f ` + keeperPID + `
printf '#!/bin/sh\necho $$ > ` + keeperPID + `\nexec env KEEPER_SECRET=$(head -c 18 /dev/urandom | base64) sleep 86400\n' > /work/keeper.sh; chmod +x /work/keeper.sh
setsid nohup sh /work/keeper.sh >/dev/null 2>&1 &
for i in $(seq 1 100); do ` + keeperHolds + ` && break; sleep 0.1; done
`

// keeperHolds is true once the process the pid file names holds the
// secret in its environment.
const keeperHolds = `p="$(cat ` + keeperPID + ` 2>/dev/null)" && [ -n "$p" ] && tr "\000" "\n" < "/proc/$p/environ" 2>/dev/null | grep -q "^KEEPER_SECRET="`

// keeperAlive prints keeper-alive when the guest runs the keeper it was
// started with: the process whose environment holds the secret.
const keeperAlive = keeperHolds + ` && echo keeper-alive
`

// keeperSecret is the secret the keeper holds, from its environment.
const keeperSecret = `p="$(cat ` + keeperPID + ` 2>/dev/null)"; tr "\000" "\n" < "/proc/$p/environ" 2>/dev/null | sed -n 's/^KEEPER_SECRET=//p'
`

// says logs the daemon's lines that carry any of the fields.
func says(t *testing.T, d *offHostDaemon, fields ...string) {
	t.Helper()
	for _, line := range strings.Split(d.logs.String(), "\n") {
		if slices.ContainsFunc(fields, func(field string) bool { return strings.Contains(line, field) }) {
			t.Logf("%s: %s", d.name, strings.TrimSpace(line))
		}
	}
}

// asMemoryRig is an off-host daemon as the memory suite's helpers read
// one: its manager and its config, with no log of its own.
func asMemoryRig(d *offHostDaemon) *memoryRig {
	return &memoryRig{manager: d.manager, driver: d.driver, config: d.config, log: &memoryLog{}}
}

// importedImage is the one image under the daemon's image dataset (the
// one a resume imported), as its dataset and as the directory it is
// mounted at.
func importedImage(t *testing.T, config vm.Config) (dataset, dir string) {
	t.Helper()
	names := poolListing(t, config.ImageDataset)
	if len(names) != 2 || names[0] != config.ImageDataset {
		t.Fatalf("under %s the pool holds %v, want the one image a resume imported", config.ImageDataset, names)
	}
	return names[1], zfsCommand(t, "zfs", "get", "-Hp", "-o", "value", "mountpoint", names[1])
}

func TestVMOffHostMemory(t *testing.T) {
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
	prefix := fmt.Sprintf("offhost-memory-%d", time.Now().Unix())
	bucketKeys := func(under string) []s3.Object {
		t.Helper()
		listed, err := objects.ListAll(ctx, prefix+"/"+under)
		if err != nil {
			t.Fatal(err)
		}
		return listed
	}
	defer func() {
		// Whatever a failure left in the bucket.
		for _, object := range bucketKeys("") {
			_ = objects.Delete(ctx, object.Key)
		}
	}()
	master := make([]byte, offhost.KeySize)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}

	// The second daemon is the suite's usual one, the standing pool,
	// keeping memory images in a dataset of the suite's. The pool as the
	// test found it is registered before that dataset is made, so it is
	// checked after the cleanup that destroys it (the last registered
	// cleanup runs first).
	var baseline []string
	var base string
	config := vmTestConfig(t)
	t.Cleanup(func() {
		got := poolListing(t, config.Pool)
		if slices.Contains(got, base) {
			// The first daemon's base image, received for a restore.
			t.Logf("destroying the base image the test left: %s", base)
			_ = exec.Command("zfs", "destroy", "-r", base).Run()
			got = poolListing(t, config.Pool)
		}
		if !slices.Equal(got, baseline) {
			t.Errorf("the standing pool is not as the test found it:\n%v\nwant\n%v", got, baseline)
		}
	})
	// Clear what an aborted attempt left.
	standingPoolCleared(t, config)
	if poolListing(t, config.Pool) != nil && slices.Contains(poolListing(t, config.Pool), config.Pool+"/teploy-img-vmtest") {
		t.Fatalf("%s is in the pool before the test: a previous attempt left it", config.Pool+"/teploy-img-vmtest")
	}
	baseline = poolListing(t, config.Pool)
	config = memoryTestConfig(t)

	// The first daemon has a pool of its own, and keeps its images there.
	configA := offHostPoolA(t, config)
	configA.ImageDataset = configA.Pool + "/teploy-img-vmtest"
	configA.ImageMountDir = "/run/teploy-vmtest-images-a"
	configA.HostSecret = "/run/teploy-vmtest-host.secret-a"
	t.Cleanup(func() {
		_ = os.RemoveAll(configA.ImageMountDir)
		_ = os.Remove(configA.HostSecret)
	})
	base = thisTestsBase(t, config, configA)

	a := startOffHostDaemon(t, "memory-a", configA, objects, prefix, master, nil, nil)
	aClosed := false
	defer func() {
		if !aClosed {
			for _, current := range a.manager.List() {
				_ = a.manager.Destroy(ctx, current.ID)
			}
			_ = a.driver.Close(ctx)
		}
	}()
	// The second daemon keeps no local disk copy: its resume is a restore
	// from the bucket, the memory image with it.
	b := startOffHostDaemon(t, "memory-b", config, objects, prefix, master, nil, func(m *run.Manager) { m.LocalCache = run.LocalDrop })
	defer func() {
		for _, current := range b.manager.List() {
			_ = b.manager.Destroy(ctx, current.ID)
		}
		_ = b.driver.Close(ctx)
	}()
	limits := &run.Limits{MemoryMB: 512, CPUs: 1}
	create := func() string {
		t.Helper()
		created, err := a.manager.Create(ctx, run.CreateRequest{Image: vm.GoldenImage, TTLSec: 3600, Limits: limits})
		if err != nil {
			t.Fatalf("create on the first daemon: %v\n%s", err, a.logs.String())
		}
		return created.ID
	}

	// --- a stop with its memory on the first daemon is a resume from
	// that memory on the second.
	id := create()
	guestStarts(t, asMemoryRig(a), id)
	if got := vmRun(t, a.manager, id, keeperStart+keeperAlive, "", nil, 30*time.Second); got.code != 0 || !strings.Contains(got.stdout, "keeper-alive") {
		t.Fatalf("the keeper did not start: %+v\n%s", got, a.logs.String())
	}
	secret := a.exec(t, id, keeperSecret, 30*time.Second)
	if len(secret) < 16 {
		t.Fatalf("the keeper holds the secret %q", secret)
	}
	reseedsBefore := forkReseeds(t, asMemoryRig(a), id)
	began := time.Now()
	stopped := a.stopDurable(t, id)
	stopTook := time.Since(began)
	if stopped.Remote == nil || stopped.Remote.MemorySnapshot == "" {
		t.Fatalf("the stop uploaded no memory image: %+v\n%s", stopped.Remote, a.logs.String())
	}
	memory := stopped.Remote.MemorySnapshot
	held := bucketKeys("v1/snap/" + memory + "/")
	if len(held) < 2 {
		t.Fatalf("the bucket holds %d objects of the memory image %s", len(held), memory)
	}
	var memoryBytes int64
	for _, object := range held {
		memoryBytes += object.Size
	}
	t.Logf("the memory image of a 512 MiB guest in the bucket: %d objects, %.1f MiB", len(held), float64(memoryBytes)/(1<<20))

	began = time.Now()
	resumed, err := b.manager.Resume(ctx, id, 0)
	if err != nil {
		t.Fatalf("resume on the second daemon: %v\n%s", err, b.logs.String())
	}
	resumeTook := time.Since(began)
	if resumed.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("the run resumed from %q, want %q; the second daemon said:\n%s", resumed.ResumedFrom, run.ResumedFromMemory, b.logs.String())
	}
	guestCameBack(t, asMemoryRig(b), id, reseedsBefore, true)
	if got := vmRun(t, b.manager, id, keeperAlive+keeperSecret, "", nil, 30*time.Second); !strings.Contains(got.stdout, "keeper-alive") || !strings.Contains(got.stdout, secret) {
		t.Fatalf("the secret that no disk held did not come back: %+v", got)
	}

	// The image the second daemon imported is as one it saved itself:
	// encrypted and read-only, its directory and its files root's, and
	// readable by the VM restored from it, which runs as another user.
	dataset, dir := importedImage(t, config)
	for name, want := range map[string]string{"encryption": "aes-256-gcm", "readonly": "on", "keystatus": "available", "mounted": "yes"} {
		if got := zfsProperty(t, dataset, name); got != want {
			t.Errorf("the imported image's %s is %q, want %q", name, got, want)
		}
	}
	uid := func(info os.FileInfo) uint32 { return info.Sys().(*syscall.Stat_t).Uid }
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o755 || uid(info) != 0 {
		t.Errorf("the imported image's directory is %v, mode %v: want root's with mode 0755", info, err)
	}
	var names []string
	for _, entry := range mustReadDir(t, dir) {
		info, _ := entry.Info()
		if uid(info) != 0 {
			t.Errorf("the imported image's %s belongs to uid %d", entry.Name(), uid(info))
		}
		names = append(names, fmt.Sprintf("%s %04o", entry.Name(), info.Mode().Perm()))
	}
	if got := strings.Join(names, ", "); got != "config.json 0444, memory-ranges 0444, state.json 0444" {
		t.Errorf("the imported image holds %s", got)
	}
	// The secret is in the guest's memory alone: in none of the
	// service's own files, then, in the clear.
	if data := os.Getenv("SBX_S3_TEST_DATA"); data != "" {
		if out, _ := exec.Command("grep", "-rlF", secret, filepath.Join(data, os.Getenv("SBX_S3_TEST_BUCKET"), prefix)).Output(); len(out) > 0 {
			t.Fatalf("the secret the guest held in memory is in the clear in the bucket's files: %s", out)
		}
	} else {
		t.Logf("SBX_S3_TEST_DATA is not set: the bucket's files were not searched for the secret in the clear")
	}
	t.Logf("stop with memory, and its upload: %s; resume from memory on another daemon: %s", stopTook.Round(time.Millisecond), resumeTook.Round(time.Millisecond))
	says(t, b, "vm restore steps", "vm memory image imported", "snapshot restored from remote storage")

	// --- the second daemon saves that VM, restored from an imported
	// image, with its memory again.
	reseedsBefore = forkReseeds(t, asMemoryRig(b), id)
	own := b.stopDurable(t, id)
	if own.Remote == nil || own.Remote.MemorySnapshot == "" || own.Remote.MemorySnapshot == memory {
		t.Fatalf("the second daemon's own stop uploaded no image of its own: %+v", own.Remote)
	}
	resumed, err = b.manager.Resume(ctx, id, 0)
	if err != nil {
		t.Fatalf("resume from the second daemon's own image: %v\n%s", err, b.logs.String())
	}
	if resumed.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("resume from the second daemon's own image resumed from %q, want %q\n%s", resumed.ResumedFrom, run.ResumedFromMemory, b.logs.String())
	}
	guestCameBack(t, asMemoryRig(b), id, reseedsBefore, true)
	if err := b.manager.Destroy(ctx, id); err != nil {
		t.Fatalf("destroy on the second daemon: %v", err)
	}
	if left := poolListing(t, config.ImageDataset); !slices.Equal(left, []string{config.ImageDataset}) {
		t.Fatalf("images left on the second daemon's pool: %v", left)
	}

	// --- an explicit memory checkpoint of a running run is what the
	// second daemon resumes from once the first daemon is lost, and it
	// comes back as the checkpoint was: not as the lost host's VM went on.
	id = create()
	guestStarts(t, asMemoryRig(a), id)
	if got := vmRun(t, a.manager, id, keeperStart+keeperAlive, "", nil, 30*time.Second); got.code != 0 || !strings.Contains(got.stdout, "keeper-alive") {
		t.Fatalf("the keeper did not start: %+v\n%s", got, a.logs.String())
	}
	secret = a.exec(t, id, keeperSecret, 30*time.Second)
	reseedsBefore = forkReseeds(t, asMemoryRig(a), id)
	began = time.Now()
	checkpoint, err := a.manager.CheckpointExplicit(ctx, id, run.CheckpointRequest{Memory: true})
	if err != nil || checkpoint == nil || !checkpoint.Memory || checkpoint.MemoryImage == "" || checkpoint.Snapshot == "" {
		t.Fatalf("explicit memory checkpoint: %+v, %v\n%s", checkpoint, err, a.logs.String())
	}
	checkpointTook := time.Since(began)
	var checkpointMemoryBytes int64
	for _, object := range bucketKeys("v1/snap/" + checkpoint.MemoryImage + "/") {
		checkpointMemoryBytes += object.Size
	}
	a.exec(t, id, "echo after-the-checkpoint > /work/later", 30*time.Second)
	if _, err := a.manager.CheckpointExplicit(ctx, id, run.CheckpointRequest{Memory: true}); !errors.Is(err, run.ErrTooManyRequests) {
		t.Fatalf("a second memory checkpoint at once: %v, want %v", err, run.ErrTooManyRequests)
	}
	if held := bucketKeys("v1/snap/" + checkpoint.MemoryImage + "/"); len(held) < 2 {
		t.Fatalf("the bucket holds %d objects of the checkpoint's memory image", len(held))
	}

	// The first daemon is lost: its daemon gone, its VM with it.
	loseHost(t, a)
	aClosed = true
	began = time.Now()
	resumed, err = b.manager.ResumeWith(ctx, id, run.ResumeRequest{Takeover: true})
	if err != nil {
		t.Fatalf("takeover on the second daemon: %v\n%s", err, b.logs.String())
	}
	takeoverTook := time.Since(began)
	if resumed.ResumedFrom != run.ResumedFromMemory {
		t.Fatalf("the taken-over run resumed from %q, want %q; the second daemon said:\n%s", resumed.ResumedFrom, run.ResumedFromMemory, b.logs.String())
	}
	guestCameBack(t, asMemoryRig(b), id, reseedsBefore, true)
	got := vmRun(t, b.manager, id, keeperAlive+keeperSecret+"cat /work/later 2>/dev/null", "", nil, 30*time.Second)
	if !strings.Contains(got.stdout, "keeper-alive") || !strings.Contains(got.stdout, secret) || strings.Contains(got.stdout, "after-the-checkpoint") {
		t.Fatalf("after the takeover: %+v", got)
	}
	says(t, b, "vm restore steps", "vm memory image imported", "snapshot restored from remote storage")
	t.Logf("explicit memory checkpoint of the same guest: %s, of which the VM was paused %d ms (its memory image in the bucket: %.1f MiB; its disk: %s); takeover resume from it on another daemon: %s",
		checkpointTook.Round(time.Millisecond), checkpoint.PauseMs, float64(checkpointMemoryBytes)/(1<<20), mib(checkpoint.StoredBytes), takeoverTook.Round(time.Millisecond))
	if err := b.manager.Destroy(ctx, id); err != nil {
		t.Fatalf("destroy on the second daemon: %v", err)
	}

	// With every run destroyed, one collection empties the bucket: the
	// memory images with the disk snapshots they pair with.
	if err := b.manager.CollectRemote(ctx); err != nil {
		t.Fatalf("collect: %v\n%s", err, b.logs.String())
	}
	if after := bucketKeys(""); len(after) != 0 {
		var keys []string
		for _, object := range after {
			keys = append(keys, object.Key)
		}
		t.Fatalf("left in the bucket with every run destroyed: %v", keys)
	}
	if left := poolListing(t, config.ImageDataset); !slices.Equal(left, []string{config.ImageDataset}) {
		t.Fatalf("images left on the second daemon's pool: %v", left)
	}
	// The suite hands the standing pool back as it found it.
	if err := b.driver.Transfer().Reclaim(ctx); err != nil {
		t.Fatal(err)
	}
}
