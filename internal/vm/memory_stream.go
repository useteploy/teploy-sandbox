package vm

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/useteploy/teploy-sandbox/internal/run"
)

// Off-host memory image extent-stream format (R1, design §6).
//
// A sealed memory image consists of config.json, state.json, and a sparse
// memory-ranges file. Uploading memory-ranges verbatim would ship hundreds of
// megabytes or gigabytes of zero pages. Instead, encodeMemoryStream writes a
// self-describing binary stream:
//
//   - 8-byte magic: "TPMEM01\n"
//   - uint32be metaLen (<= 64 KiB) + JSON MemoryStreamMeta (host-local key omitted)
//   - uint32be configLen (<= imageConfigMaxBytes) + config.json bytes
//   - uint32be stateLen  (<= imageStateMaxBytes)  + state.json bytes
//   - uint64be logicalSize (in [memoryMB MiB, imageNeedsBytes(memoryMB)])
//   - zero or more data extents: uint64be offset, uint64be length, length bytes
//     (strictly non-overlapping, monotonically increasing, within logicalSize)
//   - sentinel: uint64be(0), uint64be(0), immediately followed by EOF.
//
// On encode, SEEK_DATA/SEEK_HOLE skips filesystem holes in O(1) without reading
// them, and 4 KiB all-zero pages inside allocated regions are skipped as well so
// zero pages are never emitted. On decode, Truncate(logicalSize) creates a sparse
// file and only non-zero extents are written, preserving holes on the target pool.

var memoryStreamMagic = [8]byte{'T', 'P', 'M', 'E', 'M', '0', '1', '\n'}

const (
	memoryStreamVersion  = 1
	memoryStreamMaxMeta  = 64 << 10
	memoryStreamPageSize = 4096
	memoryStreamBufSize  = 256 << 10 // multiple of memoryStreamPageSize
)

// MemoryStreamMeta is the header carried inside an off-host memory image stream.
// It never carries any host-local ZFS encryption key: the destination host
// generates a fresh local encryption key for the imported dataset.
type MemoryStreamMeta struct {
	Version    int    `json:"version"`
	ImageID    string `json:"imageId"`
	Disk       string `json:"disk"`
	DiskNode   string `json:"diskNode,omitempty"`
	MAC        string `json:"mac,omitempty"`
	ConfigMAC  string `json:"configMac,omitempty"`
	CPUs       int    `json:"cpus"`
	MemoryMB   int    `json:"memoryMb"`
	Class      string `json:"class"`
	Hypervisor string `json:"hypervisor,omitempty"`
	Kernel     string `json:"kernel,omitempty"`
}

func memoryStreamMetaFrom(img *run.MemoryImage) MemoryStreamMeta {
	return MemoryStreamMeta{
		Version:    memoryStreamVersion,
		ImageID:    img.ID,
		Disk:       img.Disk,
		DiskNode:   img.DiskNode,
		MAC:        img.MAC,
		ConfigMAC:  img.ConfigMAC,
		CPUs:       img.CPUs,
		MemoryMB:   img.MemoryMB,
		Class:      img.Class,
		Hypervisor: img.Hypervisor,
		Kernel:     img.Kernel,
	}
}

// encodeMemoryStream reads the sealed image files from dir (strictly through
// os.OpenRoot so symlinks can never escape) and writes the extent-stream to w.
func encodeMemoryStream(dir string, meta MemoryStreamMeta, w io.Writer) error {
	if meta.Version == 0 {
		meta.Version = memoryStreamVersion
	}
	if meta.Version != memoryStreamVersion {
		return fmt.Errorf("unsupported memory stream version %d", meta.Version)
	}
	if meta.MemoryMB <= 0 || meta.CPUs <= 0 || meta.Class == "" || meta.Disk == "" {
		return errors.New("incomplete memory stream metadata")
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if len(metaBytes) > memoryStreamMaxMeta {
		return fmt.Errorf("memory stream metadata is %d bytes (max %d)", len(metaBytes), memoryStreamMaxMeta)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open image dir: %w", err)
	}
	defer root.Close()

	bw := bufio.NewWriterSize(w, memoryStreamBufSize)
	if _, err := bw.Write(memoryStreamMagic[:]); err != nil {
		return err
	}
	if err := writeLenBytes32(bw, metaBytes); err != nil {
		return err
	}
	if err := writeRootFile32(root, imageConfigFile, imageConfigMaxBytes, bw); err != nil {
		return err
	}
	if err := writeRootFile32(root, imageStateFile, imageStateMaxBytes, bw); err != nil {
		return err
	}

	memFile, err := root.Open(imageMemoryFile)
	if err != nil {
		return fmt.Errorf("open %s: %w", imageMemoryFile, err)
	}
	defer memFile.Close()
	info, err := memFile.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", imageMemoryFile, err)
	}
	logicalSize := info.Size()
	minBytes := int64(meta.MemoryMB) << 20
	maxBytes := imageNeedsBytes(meta.MemoryMB)
	if logicalSize < minBytes || logicalSize > maxBytes {
		return fmt.Errorf("%s size %d outside allowed [%d, %d]", imageMemoryFile, logicalSize, minBytes, maxBytes)
	}
	if err := binary.Write(bw, binary.BigEndian, uint64(logicalSize)); err != nil {
		return err
	}
	if err := writeSparseExtents(memFile, logicalSize, bw); err != nil {
		return err
	}
	return bw.Flush()
}

func writeLenBytes32(w io.Writer, b []byte) error {
	if err := binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func writeRootFile32(root *os.Root, name string, maxBytes int64, w io.Writer) error {
	f, err := root.Open(name)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", name)
	}
	if info.Size() < 0 || info.Size() > maxBytes {
		return fmt.Errorf("%s is %d bytes (max %d)", name, info.Size(), maxBytes)
	}
	if err := binary.Write(w, binary.BigEndian, uint32(info.Size())); err != nil {
		return err
	}
	n, err := io.Copy(w, io.LimitReader(f, info.Size()))
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}
	if n != info.Size() {
		return fmt.Errorf("%s truncated: copied %d of %d bytes", name, n, info.Size())
	}
	return nil
}

// writeSparseExtents streams non-zero data extents of f (up to logicalSize)
// using SEEK_DATA/SEEK_HOLE when supported by the filesystem, and additionally
// skips all-zero 4 KiB pages within allocated ranges so zero pages are never
// emitted on either sparse or non-sparse filesystems.
func writeSparseExtents(f *os.File, logicalSize int64, w io.Writer) error {
	buf := make([]byte, memoryStreamBufSize)
	useSeekData := true
	pos := int64(0)
	for pos < logicalSize {
		dataStart, dataEnd := pos, logicalSize
		if useSeekData {
			ds, de, supported, done, err := nextDataRange(f, pos, logicalSize)
			if err != nil {
				return fmt.Errorf("seek data in %s: %w", imageMemoryFile, err)
			}
			if done {
				break
			}
			if !supported {
				useSeekData = false
			} else {
				dataStart, dataEnd = ds, de
			}
		}
		if dataStart >= logicalSize {
			break
		}
		if dataEnd > logicalSize {
			dataEnd = logicalSize
		}
		if err := emitNonZeroRange(f, dataStart, dataEnd, buf, w); err != nil {
			return err
		}
		pos = dataEnd
	}
	// Sentinel: offset=0, length=0.
	var sentinel [16]byte
	_, err := w.Write(sentinel[:])
	return err
}

func emitNonZeroRange(f *os.File, start, end int64, buf []byte, w io.Writer) error {
	var hdr [16]byte
	for off := start; off < end; {
		want := min(int64(len(buf)), end-off)
		n, err := f.ReadAt(buf[:want], off)
		if n > 0 {
			chunk := buf[:n]
			// Scan in memoryStreamPageSize steps, coalescing consecutive non-zero
			// slices into a single extent write.
			runStart := -1
			for p := 0; p < len(chunk); p += memoryStreamPageSize {
				pEnd := min(p+memoryStreamPageSize, len(chunk))
				if isAllZero(chunk[p:pEnd]) {
					if runStart >= 0 {
						binary.BigEndian.PutUint64(hdr[0:8], uint64(off+int64(runStart)))
						binary.BigEndian.PutUint64(hdr[8:16], uint64(p-runStart))
						if _, wErr := w.Write(hdr[:]); wErr != nil {
							return wErr
						}
						if _, wErr := w.Write(chunk[runStart:p]); wErr != nil {
							return wErr
						}
						runStart = -1
					}
					continue
				}
				if runStart < 0 {
					runStart = p
				}
			}
			if runStart >= 0 {
				binary.BigEndian.PutUint64(hdr[0:8], uint64(off+int64(runStart)))
				binary.BigEndian.PutUint64(hdr[8:16], uint64(len(chunk)-runStart))
				if _, wErr := w.Write(hdr[:]); wErr != nil {
					return wErr
				}
				if _, wErr := w.Write(chunk[runStart:]); wErr != nil {
					return wErr
				}
			}
			off += int64(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("read %s at %d: %w", imageMemoryFile, off, err)
		}
	}
	return nil
}

func isAllZero(b []byte) bool {
	// Check 8 bytes at a time for speed on large guest RAM.
	i := 0
	for ; i+8 <= len(b); i += 8 {
		if binary.LittleEndian.Uint64(b[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < len(b); i++ {
		if b[i] != 0 {
			return false
		}
	}
	return true
}

// readMemoryStreamHeader reads and validates the magic and MemoryStreamMeta
// prefix from r, returning a buffered reader positioned right before config.json.
// Calling this BEFORE creating a local ZFS dataset lets ImportMemory reject a
// mismatched hostClass, size, or disk GUID with zero local dataset allocation.
func readMemoryStreamHeader(r io.Reader) (MemoryStreamMeta, *bufio.Reader, error) {
	br := bufio.NewReaderSize(r, memoryStreamBufSize)
	var magic [8]byte
	if _, err := io.ReadFull(br, magic[:]); err != nil {
		return MemoryStreamMeta{}, nil, fmt.Errorf("read memory stream magic: %w", err)
	}
	if magic != memoryStreamMagic {
		return MemoryStreamMeta{}, nil, errors.New("invalid memory stream magic")
	}
	var metaLen uint32
	if err := binary.Read(br, binary.BigEndian, &metaLen); err != nil {
		return MemoryStreamMeta{}, nil, fmt.Errorf("read memory stream metadata length: %w", err)
	}
	if metaLen == 0 || metaLen > memoryStreamMaxMeta {
		return MemoryStreamMeta{}, nil, fmt.Errorf("invalid memory stream metadata length %d", metaLen)
	}
	metaBytes := make([]byte, metaLen)
	if _, err := io.ReadFull(br, metaBytes); err != nil {
		return MemoryStreamMeta{}, nil, fmt.Errorf("read memory stream metadata: %w", err)
	}
	var meta MemoryStreamMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return MemoryStreamMeta{}, nil, fmt.Errorf("decode memory stream metadata: %w", err)
	}
	if meta.Version != memoryStreamVersion {
		return MemoryStreamMeta{}, nil, fmt.Errorf("unsupported memory stream version %d", meta.Version)
	}
	if meta.MemoryMB <= 0 || meta.CPUs <= 0 || meta.CPUs > 4096 || meta.Class == "" || meta.Disk == "" {
		return MemoryStreamMeta{}, nil, errors.New("memory stream metadata is incomplete")
	}
	return meta, br, nil
}

// decodeMemoryStreamBody writes config.json, state.json, and sparse
// memory-ranges from br (positioned immediately after MemoryStreamMeta) into
// dir through os.OpenRoot, setting mode 0444 and verifying strict extent bounds
// and exact EOF.
func decodeMemoryStreamBody(br *bufio.Reader, dir string, memoryMB int) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open target image dir: %w", err)
	}
	defer root.Close()

	if err := readRootFile32(br, root, imageConfigFile, imageConfigMaxBytes); err != nil {
		return err
	}
	if err := readRootFile32(br, root, imageStateFile, imageStateMaxBytes); err != nil {
		return err
	}

	var logicalSize uint64
	if err := binary.Read(br, binary.BigEndian, &logicalSize); err != nil {
		return fmt.Errorf("read %s logical size: %w", imageMemoryFile, err)
	}
	minBytes := uint64(memoryMB) << 20
	maxBytes := uint64(imageNeedsBytes(memoryMB))
	if logicalSize < minBytes || logicalSize > maxBytes {
		return fmt.Errorf("%s logical size %d outside allowed [%d, %d]", imageMemoryFile, logicalSize, minBytes, maxBytes)
	}

	memFile, err := root.OpenFile(imageMemoryFile, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", imageMemoryFile, err)
	}
	defer func() {
		if memFile != nil {
			_ = memFile.Close()
		}
	}()
	if err := memFile.Truncate(int64(logicalSize)); err != nil {
		return fmt.Errorf("size %s to %d: %w", imageMemoryFile, logicalSize, err)
	}

	var prevEnd uint64
	var hdr [16]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return fmt.Errorf("read %s extent header: %w", imageMemoryFile, err)
		}
		offset := binary.BigEndian.Uint64(hdr[0:8])
		length := binary.BigEndian.Uint64(hdr[8:16])
		if offset == 0 && length == 0 {
			break
		}
		if length == 0 {
			return fmt.Errorf("invalid zero-length extent at offset %d", offset)
		}
		if offset < prevEnd {
			return fmt.Errorf("out-of-order or overlapping extent at offset %d (previous end %d)", offset, prevEnd)
		}
		if offset > logicalSize || length > logicalSize-offset {
			return fmt.Errorf("extent [%d, +%d) exceeds logical size %d", offset, length, logicalSize)
		}
		if _, err := memFile.Seek(int64(offset), io.SeekStart); err != nil {
			return fmt.Errorf("seek %s to %d: %w", imageMemoryFile, offset, err)
		}
		if _, err := io.CopyN(memFile, br, int64(length)); err != nil {
			return fmt.Errorf("write %s extent at %d: %w", imageMemoryFile, offset, err)
		}
		prevEnd = offset + length
	}
	// Require exact EOF after the sentinel (no trailing garbage).
	var extra [1]byte
	n, err := br.Read(extra[:])
	if n > 0 || !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing bytes after memory stream sentinel")
	}
	if err := memFile.Chmod(0o444); err != nil {
		return fmt.Errorf("chmod %s: %w", imageMemoryFile, err)
	}
	if err := memFile.Close(); err != nil {
		memFile = nil
		return fmt.Errorf("close %s: %w", imageMemoryFile, err)
	}
	memFile = nil
	return nil
}

func readRootFile32(br *bufio.Reader, root *os.Root, name string, maxBytes int64) error {
	var size uint32
	if err := binary.Read(br, binary.BigEndian, &size); err != nil {
		return fmt.Errorf("read %s length: %w", name, err)
	}
	if int64(size) > maxBytes {
		return fmt.Errorf("%s is %d bytes (max %d)", name, size, maxBytes)
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	if _, err := io.CopyN(f, br, int64(size)); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := f.Chmod(0o444); err != nil {
		return fmt.Errorf("chmod %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		f = nil
		return fmt.Errorf("close %s: %w", name, err)
	}
	f = nil
	return nil
}
