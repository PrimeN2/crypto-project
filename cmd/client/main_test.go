package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"crypto-project/internal/client"
)

type onceReadError struct{ err error }

func (r *onceReadError) Read([]byte) (int, error) {
	if r.err == nil {
		return 0, io.EOF
	}
	err := r.err
	r.err = nil
	return 0, err
}

func TestMenuStopsOnReadError(t *testing.T) {
	cause := errors.New("test input failure")
	for name, prefix := range map[string]string{
		"menu":            "",
		"login prompt":    "1\n",
		"oversized input": strings.Repeat("x", 5000),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			reader := bufio.NewReader(io.MultiReader(strings.NewReader(prefix), &onceReadError{err: cause}))
			ui := &console{api: &client.Client{}, reader: reader}
			err := ui.run(ctx)
			if !errors.Is(err, errInputRead) || !errors.Is(err, cause) {
				t.Fatalf("menu returned %v, want fatal input error wrapping %v", err, cause)
			}
		})
	}
}

func TestReadAfterLongLine(t *testing.T) {
	ui := &console{reader: bufio.NewReader(strings.NewReader(strings.Repeat("x", 5000) + "\n0\n"))}
	if _, err := ui.ask(context.Background(), "", false); err == nil || errors.Is(err, errInputRead) {
		t.Fatalf("oversized line returned %v, want recoverable input error", err)
	}
	if line, err := ui.ask(context.Background(), "", false); err != nil || line != "0" {
		t.Fatalf("next command = %q, %v", line, err)
	}
}
