package run

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fenceRT is a runtime that calls a hook inside a snapshot and inside the
// removal of one.
type fenceRT struct {
	*fakeRT
	onSnapshot, onRemoveImage func()
}

func (f *fenceRT) Snapshot(ctx context.Context, id, volume, ref string) error {
	if f.onSnapshot != nil {
		f.onSnapshot()
	}
	return f.fakeRT.Snapshot(ctx, id, volume, ref)
}

func (f *fenceRT) RemoveImage(ctx context.Context, ref string) error {
	if f.onRemoveImage != nil {
		f.onRemoveImage()
	}
	return f.fakeRT.RemoveImage(ctx, ref)
}

// fenceRemote is remote storage as far as a checkpoint reaches, with a hook
// in each of its steps.
type fenceRemote struct {
	OffHost
	onUpload, onAdvance, onVerify func()
	advanceErr                    error
	advances                      int
}

func (r *fenceRemote) Upload(context.Context, UploadRequest) (UploadResult, error) {
	if r.onUpload != nil {
		r.onUpload()
	}
	return UploadResult{ID: "uploaded", Key: "key-uploaded", KID: "kid-uploaded", StreamSHA256: "sha-uploaded"}, nil
}

func (r *fenceRemote) Advance(context.Context, RemoteRecord) (string, error) {
	r.advances++
	if r.onAdvance != nil {
		r.onAdvance()
	}
	return "key-advanced", r.advanceErr
}

func (r *fenceRemote) Verify(context.Context, string) error {
	if r.onVerify != nil {
		r.onVerify()
	}
	return nil
}

func (r *fenceRemote) HasLocal(context.Context, string) (bool, error) { return true, nil }

// What a checkpoint may write on a Run.
type checkpointBooking struct {
	Checkpoints            []string
	Last                   *CheckpointInfo
	CapturedAt, Next       time.Time
	Base, Key, KID, PinKID string
	PinSHA                 string
	Generation             uint64
	Held, FirstTried       bool
}

func bookingLocked(live *Run) checkpointBooking {
	return checkpointBooking{
		Checkpoints: append([]string(nil), live.checkpoints...), Last: cloneCheckpointInfo(live.lastCheckpoint),
		CapturedAt: live.lastCapturedAt, Next: live.nextCheckpointAt,
		Base: live.base, Key: live.remoteKey, KID: live.remoteKID, PinKID: live.remotePinKID, PinSHA: live.remotePinSHA256,
		Generation: live.remoteGen, Held: live.remoteHeld, FirstTried: live.firstRecordTried,
	}
}

// Every write a checkpoint makes is made only for the VM it was taken of.
// The VM is replaced in the registry inside each of the checkpoint's steps,
// once by the next container generation of the same Run and once by another
// Run at the same generation, always under the same container ID; whatever
// step it was, the checkpoint writes nothing after it.
//
// The registry is changed by hand. During a snapshot and during a record's
// write a stop and a destroy wait for the checkpoint, so there the guards
// stand behind that wait; at the other steps nothing else holds.
func TestACheckpointWritesNothingForAnotherVM(t *testing.T) {
	replacements := map[string]func(m *Manager, id string){
		"next generation": func(m *Manager, id string) { m.runs[id].usageGen++ },
		"another Run": func(m *Manager, id string) {
			rebuilt := *m.runs[id]
			m.registerRunLocked(&rebuilt)
		},
	}
	steps := map[string]struct {
		hook     func(rt *fenceRT, remote *fenceRemote, replace func())
		local    bool // no remote storage
		advances int
	}{
		"snapshot":            {hook: func(rt *fenceRT, _ *fenceRemote, f func()) { rt.onSnapshot = f }},
		"local copies' trim":  {hook: func(rt *fenceRT, _ *fenceRemote, f func()) { rt.onRemoveImage = f }, local: true},
		"upload":              {hook: func(_ *fenceRT, r *fenceRemote, f func()) { r.onUpload = f }},
		"record's write":      {hook: func(_ *fenceRT, r *fenceRemote, f func()) { r.onAdvance = f }, advances: 1},
		"record's failure":    {hook: func(_ *fenceRT, r *fenceRemote, f func()) { r.onAdvance, r.advanceErr = f, errors.New("refused") }, advances: 1},
		"verification at end": {hook: func(_ *fenceRT, r *fenceRemote, f func()) { r.onVerify = f }, advances: 1},
	}
	for stepName, step := range steps {
		for replacementName, replace := range replacements {
			t.Run(stepName+"/"+replacementName, func(t *testing.T) {
				ctx := context.Background()
				rt := &fenceRT{fakeRT: &fakeRT{}}
				m := NewManager(rt, testLogger())
				clock := newTestClock(m)
				m.CheckpointInterval = time.Minute
				created, err := m.Create(ctx, CreateRequest{Image: "x"})
				if err != nil {
					t.Fatal(err)
				}
				remote := &fenceRemote{}
				if !step.local {
					m.OffHost = remote
				}
				m.mu.Lock()
				live := m.runs[created.ID]
				live.checkpoints = []string{"snap:one", "snap:two"}
				live.base, live.remotePinKID, live.remotePinSHA256 = "snap:two", "kid-before", "sha-before"
				m.mu.Unlock()

				var want checkpointBooking
				replaced := false
				step.hook(rt, remote, func() {
					if replaced {
						return
					}
					replaced = true
					clock.advance(time.Second)
					m.mu.Lock()
					replace(m, created.ID)
					want = bookingLocked(m.runs[created.ID])
					m.mu.Unlock()
				})
				_, _, _ = m.CheckpointRun(ctx, created.ID)
				if !replaced {
					t.Fatal("the checkpoint never came to this step")
				}
				m.mu.Lock()
				got := bookingLocked(m.runs[created.ID])
				m.mu.Unlock()
				if !reflect.DeepEqual(got, want) {
					t.Errorf("the checkpoint wrote on the VM running now:\n got %+v\nwant %+v", got, want)
				}
				if remote.advances != step.advances {
					t.Errorf("%d records written, want %d", remote.advances, step.advances)
				}
			})
		}
	}
}

// A run whose earlier VM's checkpoint is still uploading is not due: the
// checkpointer does not spend one of its few workers on being refused.
func TestARunWithAnUploadInFlightIsNotDue(t *testing.T) {
	m := NewManager(&fakeRT{}, testLogger())
	clock := newTestClock(m)
	m.CheckpointInterval = time.Minute
	created, err := m.Create(context.Background(), CreateRequest{Image: "x"})
	if err != nil {
		t.Fatal(err)
	}
	clock.advance(time.Hour)
	if due := m.dueCheckpoints(); len(due) != 1 {
		t.Fatalf("due: %v, want the one run", due)
	}
	m.checkpointUploads[created.ID] = struct{}{}
	if due := m.dueCheckpoints(); len(due) != 0 {
		t.Fatalf("due with an upload in flight: %v", due)
	}
}

// Every Run enters the registry through registerRunLocked. One put there
// without it has instance zero, and two of those are the same VM to sameVM.
func TestEveryRunIsRegisteredWithAnInstance(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	assignment := regexp.MustCompile(`\.runs\[[^\]]+\] = .*`)
	var found []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, assignment.FindAllString(string(source), -1)...)
	}
	if len(found) != 1 || found[0] != ".runs[run.ID] = run" {
		t.Fatalf("the registry is written at %q; want registerRunLocked's one write", found)
	}
}
