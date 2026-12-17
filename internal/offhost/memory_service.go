package offhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/run"
)

var _ run.OffHostMemory = (*Service)(nil)

// UploadMemory uploads a sealed VM memory image stream under PurposeMemory,
// paired with a run's disk snapshot. In custody mode it is always sealed as a
// v2 envelope under the run's current hold key (never FMK, never a base- ID).
func (s *Service) UploadMemory(ctx context.Context, req run.UploadMemoryRequest, stream io.Reader) (run.UploadMemoryResult, error) {
	start := time.Now()
	if !validID(req.ID) || IsBaseID(req.ID) {
		return run.UploadMemoryResult{}, fmt.Errorf("%w: %q is not a valid memory snapshot ID", run.ErrBadRequest, req.ID)
	}
	if !validRunID(req.Run) {
		return run.UploadMemoryResult{}, fmt.Errorf("%w: %q is not a valid run ID", run.ErrBadRequest, req.Run)
	}
	diskID := req.DiskID
	if diskID == "" {
		var err error
		if diskID, err = s.id(req.DiskRef); err != nil {
			return run.UploadMemoryResult{}, err
		}
	}
	if !validID(diskID) || IsBaseID(diskID) {
		return run.UploadMemoryResult{}, fmt.Errorf("%w: %q is not a valid disk snapshot ID", run.ErrBadRequest, diskID)
	}

	if s.store.v2() {
		tenant, err := tenantOf(req.Tenant, req.Key)
		if err != nil {
			return run.UploadMemoryResult{}, err
		}
		hold, err := s.holdKey(tenant, req.Run, req.Key)
		if err != nil {
			return run.UploadMemoryResult{}, bridgeNeedKey(err)
		}
		defer hold.Zero()

		manifest := Manifest{
			ID:           req.ID,
			Purpose:      PurposeMemory,
			Run:          req.Run,
			Tenant:       tenant,
			DiskSnapshot: diskID,
			GUID:         req.DiskGUID,
		}
		uploaded, err := s.store.UploadV2(ctx, manifest, &hold, stream)
		if err != nil {
			return run.UploadMemoryResult{}, bridgeNeedKey(s.remoteError(err))
		}
		if uploaded.fromOther {
			if err := s.standing(ctx, req.ID, tenant, req.Run, uploaded); err != nil {
				return run.UploadMemoryResult{}, bridgeNeedKey(err)
			}
			if uploaded.Purpose != PurposeMemory || uploaded.DiskSnapshot != diskID {
				return run.UploadMemoryResult{}, fmt.Errorf("%w: memory snapshot %s does not pair with disk snapshot %s", ErrCorrupt, req.ID, diskID)
			}
		}
		if _, _, err := s.store.Verify(ctx, req.ID); err != nil {
			return run.UploadMemoryResult{}, bridgeNeedKey(s.remoteError(err))
		}
		return run.UploadMemoryResult{
			ID:           uploaded.ID,
			Key:          s.goOnWith(req.Key, uploaded),
			StoredBytes:  uploaded.StoredBytes,
			StreamBytes:  uploaded.StreamBytes,
			KID:          uploaded.KID,
			StreamSHA256: uploaded.StreamSHA256,
			Took:         time.Since(start),
		}, nil
	}

	key, err := s.key(req.Run, req.Key)
	if err != nil {
		return run.UploadMemoryResult{}, err
	}
	if key, err = s.store.Keys().Rewrap(key); err != nil {
		return run.UploadMemoryResult{}, err
	}
	manifest := Manifest{
		ID:           req.ID,
		Purpose:      PurposeMemory,
		Run:          req.Run,
		DiskSnapshot: diskID,
		GUID:         req.DiskGUID,
	}
	uploaded, err := s.store.Upload(ctx, manifest, key, stream)
	if err != nil {
		return run.UploadMemoryResult{}, s.remoteError(err)
	}
	if uploaded.fromOther && (uploaded.Purpose != PurposeMemory || uploaded.Run != req.Run || uploaded.DiskSnapshot != diskID) {
		return run.UploadMemoryResult{}, fmt.Errorf("%w: memory snapshot %s does not pair with run %s disk snapshot %s", ErrCorrupt, req.ID, req.Run, diskID)
	}
	if _, _, err := s.store.Verify(ctx, req.ID); err != nil {
		return run.UploadMemoryResult{}, s.remoteError(err)
	}
	return run.UploadMemoryResult{
		ID:           uploaded.ID,
		Key:          key.Wrapped,
		StoredBytes:  uploaded.StoredBytes,
		StreamBytes:  uploaded.StreamBytes,
		StreamSHA256: uploaded.StreamSHA256,
		Took:         time.Since(start),
	}, nil
}

// DownloadMemory fetches, authenticates, and decrypts a PurposeMemory snapshot
// into dst. In custody mode it refuses v1 envelopes, enforces tenant, run,
// paired disk snapshot, hold key ID (when expected), and sealed stream SHA-256
// pin before streaming chunks.
func (s *Service) DownloadMemory(ctx context.Context, req run.DownloadMemoryRequest, dst io.Writer) error {
	if !validID(req.ID) || IsBaseID(req.ID) {
		return fmt.Errorf("%w: %q is not a valid memory snapshot ID", run.ErrBadRequest, req.ID)
	}
	if !validRunID(req.Run) {
		return fmt.Errorf("%w: %q is not a valid run ID", run.ErrBadRequest, req.Run)
	}
	diskID := req.DiskID
	if diskID == "" {
		var err error
		if diskID, err = s.id(req.DiskRef); err != nil {
			return err
		}
	}
	if !validID(diskID) || IsBaseID(diskID) {
		return fmt.Errorf("%w: %q is not a valid disk snapshot ID", run.ErrBadRequest, diskID)
	}

	if err := s.store.Pin(ctx, req.ID); err != nil {
		return err
	}
	manifest, key, err := s.store.Manifest(ctx, req.ID)
	if err != nil {
		if errors.Is(err, ErrNoSnapshot) {
			return fmt.Errorf("%w: %v", run.ErrNotFound, err)
		}
		return bridgeNeedKey(s.remoteError(err))
	}
	if manifest.Purpose != PurposeMemory {
		return fmt.Errorf("%w: snapshot %s has purpose %q, want %q", ErrCorrupt, req.ID, manifest.Purpose, PurposeMemory)
	}
	if manifest.Parent != "" || manifest.Depth != 0 {
		return fmt.Errorf("%w: memory snapshot %s must not have a parent", ErrCorrupt, req.ID)
	}
	if manifest.Run != req.Run {
		return fmt.Errorf("%w: memory snapshot %s belongs to run %s, not %s", ErrCorrupt, req.ID, manifest.Run, req.Run)
	}
	if manifest.DiskSnapshot != diskID {
		return fmt.Errorf("%w: memory snapshot %s pairs with disk snapshot %s, not %s", ErrCorrupt, req.ID, manifest.DiskSnapshot, diskID)
	}

	if s.store.v2() {
		if !manifest.v2 {
			return fmt.Errorf("%w: memory snapshot %s is v1, which is refused in key custody mode", ErrV1Refused, req.ID)
		}
		tenant := req.Tenant
		if tenant == "" {
			tenant = DefaultTenant
		}
		if manifest.Tenant != tenant {
			return fmt.Errorf("%w: memory snapshot %s belongs to tenant %s, not %s", ErrCorrupt, req.ID, manifest.Tenant, tenant)
		}
		if req.ExpectKID != "" && req.ExpectKID != run.LegacyKID && manifest.KID != req.ExpectKID {
			return fmt.Errorf("%w: memory snapshot %s is under key %s, expected %s", ErrCorrupt, req.ID, manifest.KID, req.ExpectKID)
		}
		hold, err := s.store.source().Unwrap(manifest.Tenant, manifest.Run, manifest.WrappedKey)
		if err != nil {
			return bridgeNeedKey(err)
		}
		defer hold.Zero()
		if err := manifest.openSealed(hold); err != nil {
			return s.remoteError(err)
		}
		if req.ExpectStreamSHA256 != "" && manifest.StreamSHA256 != req.ExpectStreamSHA256 {
			return fmt.Errorf("%w: memory snapshot %s stream hash %s does not match pinned %s", ErrCorrupt, req.ID, manifest.StreamSHA256, req.ExpectStreamSHA256)
		}
		return s.remoteError(s.store.DownloadV2(ctx, manifest, hold, dst))
	}

	if req.ExpectStreamSHA256 != "" && manifest.StreamSHA256 != req.ExpectStreamSHA256 {
		return fmt.Errorf("%w: memory snapshot %s stream hash %s does not match pinned %s", ErrCorrupt, req.ID, manifest.StreamSHA256, req.ExpectStreamSHA256)
	}
	return s.remoteError(s.store.Download(ctx, manifest, key, dst))
}

// VerifyMemory verifies that a PurposeMemory snapshot is whole in remote storage.
func (s *Service) VerifyMemory(ctx context.Context, id string) error {
	if !validID(id) || IsBaseID(id) {
		return fmt.Errorf("%w: %q is not a valid memory snapshot ID", run.ErrBadRequest, id)
	}
	_, _, err := s.store.Verify(ctx, id)
	return s.remoteError(err)
}
