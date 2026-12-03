package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// DefaultMemoryCheckpointMin is the default minimum interval between explicit
// memory checkpoints (POST /v1/runs/{id}/checkpoint {memory: true}) for a single
// run (--vm-memory-checkpoint-min).
const DefaultMemoryCheckpointMin = 10 * time.Minute

func (m *Manager) offHostMemory() OffHostMemory {
	if m.OffHost == nil {
		return nil
	}
	ohm, _ := m.OffHost.(OffHostMemory)
	return ohm
}

func (m *Manager) remoteMemoryKeeper() RemoteMemoryKeeper {
	if m.MemoryImages == nil {
		return nil
	}
	rmk, _ := m.MemoryImages.(RemoteMemoryKeeper)
	return rmk
}

// HostClass reports this host's VM memory compatibility class when
// --vm-memory-snapshots is active, or "" otherwise (so GET /v1/capacity stays
// byte-identical to main when memory snapshots are off).
func (m *Manager) HostClass() string {
	if rmk := m.remoteMemoryKeeper(); rmk != nil {
		return rmk.HostClass()
	}
	return ""
}

func (m *Manager) memoryCheckpointMin() time.Duration {
	if m.MemoryCheckpointMin > 0 {
		return m.MemoryCheckpointMin
	}
	return DefaultMemoryCheckpointMin
}

// memoryTransferTimeout bounds one memory image's upload or download: a
// quarter of a publish's deadline, and never under a second.
func (m *Manager) memoryTransferTimeout() time.Duration {
	return max(m.publishTimeout()/4, time.Second)
}

// uploadMemoryImage streams a sealed local memory image into off-host storage
// as PurposeMemory paired with diskRef/diskID. Always best-effort for callers
// on the stop path: a failure here never fails disk durability.
func (m *Manager) uploadMemoryImage(ctx context.Context, runID, diskRef, diskID, key, tenant string, local *MemoryImage) (*RemoteMemoryMeta, error) {
	rmk := m.remoteMemoryKeeper()
	ohm := m.offHostMemory()
	if rmk == nil || ohm == nil || local == nil {
		return nil, nil
	}
	// Its own budget, a quarter of a publish's: a memory upload that
	// fails, hangs or runs out of time costs a stop its memory, never its
	// record, which keeps the rest of the publish's deadline.
	ctx, cancelBudget := context.WithTimeout(ctx, m.memoryTransferTimeout())
	defer cancelBudget()
	release, err := m.transferSlot(ctx, true)
	if err != nil {
		return nil, err
	}
	defer release()

	pipeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	exportErrCh := make(chan error, 1)
	go func() {
		err := rmk.ExportMemory(pipeCtx, runID, local, pw)
		_ = pw.CloseWithError(err)
		exportErrCh <- err
	}()

	res, uploadErr := ohm.UploadMemory(pipeCtx, UploadMemoryRequest{
		ID:       local.ID,
		Run:      runID,
		DiskRef:  diskRef,
		DiskID:   diskID,
		DiskGUID: local.Disk,
		Key:      key,
		Tenant:   tenant,
	}, pr)
	_ = pr.CloseWithError(errors.New("memory upload ended"))
	cancel()
	exportErr := <-exportErrCh

	if uploadErr != nil {
		return nil, uploadErr
	}
	if exportErr != nil {
		return nil, exportErr
	}
	return &RemoteMemoryMeta{
		ID:           res.ID,
		Disk:         local.Disk,
		Class:        local.Class,
		Hypervisor:   local.Hypervisor,
		Kernel:       local.Kernel,
		CPUs:         local.CPUs,
		MemoryMB:     local.MemoryMB,
		StreamSHA256: res.StreamSHA256,
		StoredBytes:  res.StoredBytes,
	}, nil
}

// fetchRemoteMemory fetches and materializes an off-host memory image for
// current on a resuming host when hostClass matches. On class mismatch or any
// fetch/auth/corrupt/pool error it returns (nil, note) so resume falls back
// cleanly to cold-booting from the disk snapshot.
func (m *Manager) fetchRemoteMemory(ctx context.Context, runID string, current *Run, tenant, expectKID string) (*MemoryImage, string) {
	rmk := m.remoteMemoryKeeper()
	ohm := m.offHostMemory()
	if rmk == nil || ohm == nil || current.remoteMemory == nil {
		return nil, ""
	}
	rm := current.remoteMemory
	if !validRemoteMemoryMeta(*rm) {
		return nil, "off-host memory metadata is invalid; booting from disk"
	}
	localClass := rmk.HostClass()
	if localClass == "" || rm.Class != localClass {
		m.log.Info("off-host memory image skipped: host class differs; booting from disk",
			"id", runID, "image", rm.ID, "imageClass", rm.Class, "hostClass", localClass)
		return nil, "saved under another host class"
	}
	if rm.MemoryMB != current.limits.MemoryMB {
		return nil, fmt.Sprintf("off-host memory image is for %d MiB; booting from disk", rm.MemoryMB)
	}
	if err := m.makeMemoryRoom(ctx, m.MemoryImages.MemoryNeedsBytes(current.limits.MemoryMB)); err != nil {
		m.log.Warn("pool space could not be checked before fetching off-host memory image", "id", runID, "error", err)
	}
	release, err := m.transferSlot(ctx, false)
	if err != nil {
		return nil, "waiting for transfer slot for memory image: " + err.Error()
	}
	defer release()

	// Bounded like an upload: a resume held by a hung download could boot
	// from the disk at once.
	fetchCtx, cancel := context.WithTimeout(ctx, m.memoryTransferTimeout())
	defer cancel()
	pr, pw := io.Pipe()
	dlErrCh := make(chan error, 1)
	go func() {
		err := ohm.DownloadMemory(fetchCtx, DownloadMemoryRequest{
			ID:                 rm.ID,
			Run:                runID,
			DiskRef:            current.snapshot,
			Tenant:             tenant,
			ExpectKID:          expectKID,
			ExpectStreamSHA256: rm.StreamSHA256,
		}, pw)
		_ = pw.CloseWithError(err)
		dlErrCh <- err
	}()

	wantCPUs := rm.CPUs
	if current.limits.CPUs > 0 {
		rounded := int(current.limits.CPUs)
		if float64(rounded) < current.limits.CPUs {
			rounded++
		}
		wantCPUs = max(rounded, 1)
	}
	imported, importErr := rmk.ImportMemory(fetchCtx, runID, current.snapshot, current.limits.MemoryMB, wantCPUs, pr)
	_ = pr.CloseWithError(errors.New("memory import ended"))
	cancel()
	dlErr := <-dlErrCh

	if dlErr != nil {
		if imported != nil {
			m.releaseMemory(imported)
		}
		m.log.Warn("off-host memory image download failed; falling back to disk boot", "id", runID, "image", rm.ID, "error", dlErr)
		return nil, "off-host memory image unavailable: " + dlErr.Error()
	}
	if importErr != nil {
		if imported != nil {
			m.releaseMemory(imported)
		}
		m.log.Warn("off-host memory image import failed; falling back to disk boot", "id", runID, "image", rm.ID, "error", importErr)
		return nil, "off-host memory image not usable: " + importErr.Error()
	}
	return imported, ""
}

// withRemoteMemoryPayload returns payload with RemoteMemory set to rm.
func withRemoteMemoryPayload(payload []byte, rm *RemoteMemoryMeta) []byte {
	if rm == nil || len(payload) == 0 {
		return payload
	}
	var stored stateRun
	if err := json.Unmarshal(payload, &stored); err != nil {
		return payload
	}
	stored.RemoteMemory = cloneRemoteMemoryMeta(rm)
	out, err := json.Marshal(stored)
	if err != nil {
		return payload
	}
	return out
}
