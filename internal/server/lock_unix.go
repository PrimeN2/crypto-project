//go:build unix

package server

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func checkPrivatePermissions(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return &os.PathError{Op: "требуются права 0700 на каталог данных", Path: path, Err: os.ErrPermission}
	}
	return nil
}

func syncDirectory(f *os.File) error { return f.Sync() }

func renameObject(dir *os.File, _ string, from, to string) error {
	fd := int(dir.Fd())
	return unix.Renameat(fd, from, fd, to)
}
