//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func hideEcho(f *os.File) (func(), error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, terminalGet)
	if err == unix.ENOTTY {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	next := *old
	next.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, terminalSet, &next); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, terminalSet, old) }, nil
}
