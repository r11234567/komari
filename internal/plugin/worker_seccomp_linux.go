package plugin

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// Use the seccomp interface available in distribution Bubblewrap releases,
// including versions that predate --disable-userns. Normal Go runtime threads
// are allowed, but the Worker cannot create or enter another namespace.
func workerSandboxFilter() (*os.File, error) {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "386":
		arch = unix.AUDIT_ARCH_I386
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	case "arm":
		arch = unix.AUDIT_ARCH_ARM
	case "loong64":
		arch = unix.AUDIT_ARCH_LOONGARCH64
	default:
		return nil, errors.New("plugin sandbox has no seccomp policy for this architecture")
	}
	const (
		load32        = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		equal         = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		bitsSet       = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret           = unix.BPF_RET | unix.BPF_K
		syscallNum    = 0  // struct seccomp_data.nr
		auditArch     = 4  // struct seccomp_data.arch
		cloneFlags    = 16 // low word of the first argument on supported architectures
		namespaces    = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWTIME
		denied        = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		unimplemented = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	)
	program := []unix.SockFilter{
		{Code: load32, K: auditArch},
		{Code: equal, K: arch, Jt: 1},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: load32, K: syscallNum},
		{Code: bitsSet, K: 0x40000000, Jt: 6}, // Reject alternate x32 syscall numbers.
		{Code: equal, K: unix.SYS_UNSHARE, Jt: 5},
		{Code: equal, K: unix.SYS_SETNS, Jt: 4},
		{Code: equal, K: unix.SYS_CLONE3, Jt: 5}, // Let runtimes fall back to clone.
		{Code: equal, K: unix.SYS_CLONE, Jf: 3},
		{Code: load32, K: cloneFlags},
		{Code: bitsSet, K: namespaces, Jf: 1},
		{Code: ret, K: denied},
		{Code: ret, K: unix.SECCOMP_RET_ALLOW},
		{Code: ret, K: unimplemented},
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	err = binary.Write(writer, binary.NativeEndian, program)
	closeErr := writer.Close()
	if err != nil || closeErr != nil {
		reader.Close()
		return nil, errors.Join(err, closeErr)
	}
	return reader, nil
}
