//go:build bundled_bubblewrap

package plugin

import (
	_ "embed"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

//go:embed bubblewrap.bin
var bundledBubblewrap string

func openBundledBubblewrap() (*os.File, error) {
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	fd, err := unix.MemfdCreate("komari-bwrap", flags|unix.MFD_EXEC)
	if errors.Is(err, unix.EINVAL) {
		// Older kernels make memfds executable without MFD_EXEC.
		fd, err = unix.MemfdCreate("komari-bwrap", flags)
	}
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "komari-bwrap")
	defer file.Close()
	if _, err = io.Copy(file, strings.NewReader(bundledBubblewrap)); err == nil {
		err = file.Chmod(0500)
	}
	if err == nil {
		_, err = unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL)
	}
	if err != nil {
		return nil, err
	}
	// execve requires that the executable have no writable descriptors.
	return os.Open("/proc/self/fd/" + strconv.Itoa(fd))
}
