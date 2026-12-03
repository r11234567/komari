package datadir

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func syncDirectoryHandle(dir *os.File) error {
	conn, err := dir.SyscallConn()
	if err != nil {
		return err
	}
	var handle windows.Handle
	var openErr error
	err = conn.Control(func(fd uintptr) {
		// FlushFileBuffers needs a writable handle. An empty relative name
		// reopens this directory itself without resolving its path again.
		attrs := windows.OBJECT_ATTRIBUTES{
			RootDirectory: windows.Handle(fd),
			ObjectName:    &windows.NTUnicodeString{},
		}
		attrs.Length = uint32(unsafe.Sizeof(attrs))
		openErr = windows.NtCreateFile(&handle, windows.FILE_GENERIC_WRITE, &attrs,
			&windows.IO_STATUS_BLOCK{}, nil, 0,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	})
	if err != nil {
		return err
	}
	if openErr != nil {
		return &os.PathError{Op: "open directory for sync", Path: dir.Name(), Err: openErr}
	}
	if err := errors.Join(windows.FlushFileBuffers(handle), windows.CloseHandle(handle)); err != nil {
		return &os.PathError{Op: "sync directory", Path: dir.Name(), Err: err}
	}
	return nil
}
