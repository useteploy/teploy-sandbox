//go:build darwin

package vm

import (
	"errors"
	"os"
	"syscall"
)

// macOS SEEK_HOLE / SEEK_DATA values (from <sys/unistd.h> — inverted from Linux).
const (
	seekHole = 3
	seekData = 4
)

func nextDataRange(f *os.File, pos, logicalSize int64) (dataStart, dataEnd int64, supported, done bool, err error) {
	ds, err := syscall.Seek(int(f.Fd()), pos, seekData)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENXIO):
			return 0, 0, true, true, nil
		case errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.ENOSYS), errors.Is(err, syscall.ENOTTY):
			return pos, logicalSize, false, false, nil
		default:
			return 0, 0, true, false, err
		}
	}
	if ds >= logicalSize {
		return 0, 0, true, true, nil
	}
	de, err := syscall.Seek(int(f.Fd()), ds, seekHole)
	if err != nil {
		if errors.Is(err, syscall.ENXIO) {
			return ds, logicalSize, true, false, nil
		}
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.ENOTTY) {
			return ds, logicalSize, false, false, nil
		}
		return 0, 0, true, false, err
	}
	if de <= ds {
		de = logicalSize
	}
	return ds, de, true, false, nil
}
