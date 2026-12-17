package server

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func lockFile(f *os.File) error {
	var offset windows.Overlapped
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset)
}

func checkPrivatePermissions(_ string, _ os.FileInfo) error { return nil }

// Windows does not support FlushFileBuffers on directory handles.
func syncDirectory(_ *os.File) error { return nil }

func renameObject(_ *os.File, dir, from, to string) error {
	return os.Rename(filepath.Join(dir, from), filepath.Join(dir, to))
}
