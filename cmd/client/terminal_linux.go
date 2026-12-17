package main

import "golang.org/x/sys/unix"

const terminalGet, terminalSet = unix.TCGETS, unix.TCSETS
