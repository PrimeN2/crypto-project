package main

import (
	"os"

	"golang.org/x/sys/windows"
)

func hideEcho(f *os.File) (func(), error) {
	h := windows.Handle(f.Fd())
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		// A redirected input stream has no terminal echo.
		info, statErr := f.Stat()
		if statErr == nil && info.Mode()&os.ModeCharDevice == 0 {
			return func() {}, nil
		}
		return nil, err
	}
	if err := windows.SetConsoleMode(h, old&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, err
	}
	return func() { _ = windows.SetConsoleMode(h, old) }, nil
}
