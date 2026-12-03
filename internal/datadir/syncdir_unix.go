//go:build !windows

package datadir

import "os"

func syncDirectoryHandle(dir *os.File) error {
	return dir.Sync()
}
