package vm

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/useteploy/teploy-sandbox/internal/run"
)

func TestMemoryStreamRoundTripAndSkipsZeroPages(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	cfgBytes := []byte(`{"cpus":{"boot_vcpus":2},"memory":{"size":67108864}}`)
	stateBytes := []byte(`{"vcpus":[{"id":0}]}`)
	if err := os.WriteFile(filepath.Join(srcDir, imageConfigFile), cfgBytes, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, imageStateFile), stateBytes, 0o444); err != nil {
		t.Fatal(err)
	}

	// 64 MiB logical memory-ranges file with only 3 dirty 4 KiB pages scattered
	// across holes/zeros. The encoded extent stream must be tiny (<< 1 MiB).
	const memoryMB = 64
	const logicalSize = memoryMB << 20
	memPath := filepath.Join(srcDir, imageMemoryFile)
	f, err := os.OpenFile(memPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(logicalSize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	dirtyOffsets := []int64{0, 16<<20 + 4096, logicalSize - 4096}
	for i, off := range dirtyOffsets {
		page := bytes.Repeat([]byte{byte(0xA1 + i)}, 4096)
		if _, err := f.WriteAt(page, off); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	meta := memoryStreamMetaFrom(&run.MemoryImage{
		ID:         "01j00000000000000000000001",
		Disk:       "9988776655",
		DiskNode:   "/dev/teploy-sandbox/disk0",
		MAC:        "02:00:00:00:00:01",
		ConfigMAC:  "02:00:00:00:00:01",
		CPUs:       2,
		MemoryMB:   memoryMB,
		Class:      "class-digest-abc",
		Hypervisor: "cloud-hypervisor v54.1",
		Kernel:     "kernel-sha256",
	})

	var buf bytes.Buffer
	if err := encodeMemoryStream(srcDir, meta, &buf); err != nil {
		t.Fatalf("encodeMemoryStream: %v", err)
	}
	// 3 dirty pages = 12 KiB + headers; must be far smaller than 64 MiB!
	if buf.Len() > 64<<10 {
		t.Fatalf("encoded stream was %d bytes for 12 KiB dirty in 64 MiB; zero pages were not skipped", buf.Len())
	}

	gotMeta, br, err := readMemoryStreamHeader(&buf)
	if err != nil {
		t.Fatalf("readMemoryStreamHeader: %v", err)
	}
	if gotMeta != meta {
		t.Fatalf("decoded meta mismatch:\ngot  %+v\nwant %+v", gotMeta, meta)
	}
	if err := decodeMemoryStreamBody(br, dstDir, memoryMB); err != nil {
		t.Fatalf("decodeMemoryStreamBody: %v", err)
	}

	gotCfg, err := os.ReadFile(filepath.Join(dstDir, imageConfigFile))
	if err != nil || !bytes.Equal(gotCfg, cfgBytes) {
		t.Fatalf("config.json mismatch: err=%v got=%q", err, gotCfg)
	}
	gotState, err := os.ReadFile(filepath.Join(dstDir, imageStateFile))
	if err != nil || !bytes.Equal(gotState, stateBytes) {
		t.Fatalf("state.json mismatch: err=%v got=%q", err, gotState)
	}
	dstMem, err := os.Open(filepath.Join(dstDir, imageMemoryFile))
	if err != nil {
		t.Fatal(err)
	}
	defer dstMem.Close()
	info, err := dstMem.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != logicalSize {
		t.Fatalf("decoded memory-ranges size = %d, want %d", info.Size(), logicalSize)
	}
	pageBuf := make([]byte, 4096)
	for i, off := range dirtyOffsets {
		if _, err := dstMem.ReadAt(pageBuf, off); err != nil {
			t.Fatalf("read dirty page %d: %v", i, err)
		}
		want := bytes.Repeat([]byte{byte(0xA1 + i)}, 4096)
		if !bytes.Equal(pageBuf, want) {
			t.Fatalf("dirty page %d at %d mismatch", i, off)
		}
	}
	// Spot-check untouched hole region reads as all zeros.
	if _, err := dstMem.ReadAt(pageBuf, 8<<20); err != nil {
		t.Fatal(err)
	}
	if !isAllZero(pageBuf) {
		t.Fatal("hole page at 8 MiB was not zero")
	}
}

func TestMemoryStreamRejectsHostileInputs(t *testing.T) {
	validHeader := func(memoryMB int) []byte {
		var b bytes.Buffer
		b.Write(memoryStreamMagic[:])
		meta, _ := json.Marshal(MemoryStreamMeta{
			Version:  1,
			ImageID:  "01j00000000000000000000001",
			Disk:     "12345",
			CPUs:     1,
			MemoryMB: memoryMB,
			Class:    "cls",
		})
		_ = binary.Write(&b, binary.BigEndian, uint32(len(meta)))
		b.Write(meta)
		return b.Bytes()
	}

	t.Run("bad_magic", func(t *testing.T) {
		if _, _, err := readMemoryStreamHeader(bytes.NewReader([]byte("BADMAGIC"))); err == nil {
			t.Fatal("expected bad magic to fail")
		}
	})

	t.Run("overlapping_extents", func(t *testing.T) {
		var body bytes.Buffer
		_ = binary.Write(&body, binary.BigEndian, uint32(2))
		body.WriteString("{}")
		_ = binary.Write(&body, binary.BigEndian, uint32(2))
		body.WriteString("{}")
		_ = binary.Write(&body, binary.BigEndian, uint64(1<<20))
		// First extent [0, 4096)
		_ = binary.Write(&body, binary.BigEndian, uint64(0))
		_ = binary.Write(&body, binary.BigEndian, uint64(4096))
		body.Write(bytes.Repeat([]byte{1}, 4096))
		// Second extent overlaps at offset 2048
		_ = binary.Write(&body, binary.BigEndian, uint64(2048))
		_ = binary.Write(&body, binary.BigEndian, uint64(4096))
		body.Write(bytes.Repeat([]byte{2}, 4096))
		_ = binary.Write(&body, binary.BigEndian, uint64(0))
		_ = binary.Write(&body, binary.BigEndian, uint64(0))

		if err := decodeMemoryStreamBody(bufio.NewReader(&body), t.TempDir(), 1); err == nil {
			t.Fatal("expected overlapping extent to fail")
		}
	})

	t.Run("extent_past_logical_size", func(t *testing.T) {
		var body bytes.Buffer
		_ = binary.Write(&body, binary.BigEndian, uint32(2))
		body.WriteString("{}")
		_ = binary.Write(&body, binary.BigEndian, uint32(2))
		body.WriteString("{}")
		_ = binary.Write(&body, binary.BigEndian, uint64(1<<20))
		_ = binary.Write(&body, binary.BigEndian, uint64((1<<20)-16))
		_ = binary.Write(&body, binary.BigEndian, uint64(64))
		body.Write(bytes.Repeat([]byte{1}, 64))
		_ = binary.Write(&body, binary.BigEndian, uint64(0))
		_ = binary.Write(&body, binary.BigEndian, uint64(0))

		if err := decodeMemoryStreamBody(bufio.NewReader(&body), t.TempDir(), 1); err == nil {
			t.Fatal("expected extent exceeding logical size to fail")
		}
	})

	t.Run("trailing_bytes_after_sentinel", func(t *testing.T) {
		var full bytes.Buffer
		full.Write(validHeader(1))
		_ = binary.Write(&full, binary.BigEndian, uint32(2))
		full.WriteString("{}")
		_ = binary.Write(&full, binary.BigEndian, uint32(2))
		full.WriteString("{}")
		_ = binary.Write(&full, binary.BigEndian, uint64(1<<20))
		_ = binary.Write(&full, binary.BigEndian, uint64(0))
		_ = binary.Write(&full, binary.BigEndian, uint64(0))
		full.WriteString("garbage")

		_, br, err := readMemoryStreamHeader(&full)
		if err != nil {
			t.Fatalf("header: %v", err)
		}
		if err := decodeMemoryStreamBody(br, t.TempDir(), 1); err == nil {
			t.Fatal("expected trailing bytes after sentinel to fail")
		}
	})
}
