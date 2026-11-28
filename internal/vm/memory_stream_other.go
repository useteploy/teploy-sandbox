//go:build !linux && !darwin

package vm

import "os"

func nextDataRange(_ *os.File, pos, logicalSize int64) (dataStart, dataEnd int64, supported, done bool, err error) {
	return pos, logicalSize, false, false, nil
}
