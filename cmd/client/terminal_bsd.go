//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package main

import "golang.org/x/sys/unix"

const terminalGet, terminalSet = unix.TIOCGETA, unix.TIOCSETA
