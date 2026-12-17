package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"crypto-project/internal/block"
	"crypto-project/internal/container"
	"crypto-project/internal/protocol"
	"crypto-project/internal/server"
)

func TestNetworkWorkflow(t *testing.T) {
	if testing.Short() {
		t.Skip("local network integration")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, os.ErrPermission) {
		t.Skipf("loopback bind unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	service, err := server.Open(server.DefaultConfig(filepath.Join(dir, "server")), nil)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	defer service.Close()
	testHTTP := &httptest.Server{Listener: listener, Config: &http.Server{Handler: service}}
	testHTTP.Start()
	defer testHTTP.Close()
	alice, err := New(testHTTP.URL, "", 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	credentials := protocol.Credentials{Login: "test-alice", Password: "demo-password"}
	if err := alice.Register(ctx, credentials); err != nil {
		t.Fatal(err)
	}
	credentials.Login = "TEST-ALICE"
	if err := alice.Login(ctx, credentials); err != nil {
		t.Fatal(err)
	}
	if got := alice.ActiveLogin(); got != "test-alice" {
		t.Fatalf("active login = %q", got)
	}

	source := filepath.Join(dir, "пример с пробелами.txt")
	plain := bytes.Repeat([]byte("Привет\n"), 32768)
	if err := os.WriteFile(source, plain, 0600); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{27}, 32)
	for _, algo := range []block.Algorithm{block.RC6, block.Twofish} {
		loss := &loseUploadResponse{base: alice.http.Transport}
		alice.http.Transport = loss
		file, err := alice.Upload(ctx, source, algo, key, nil)
		alice.http.Transport = loss.base
		if err != nil {
			t.Fatal(err)
		}
		if !loss.confirmed || loss.path != "/v1/files/"+file.ID {
			t.Fatalf("%s: lost PUT was not confirmed by HEAD for %s", algo, file.ID)
		}
		if file.Size != int64(len(plain))+container.Overhead {
			t.Fatalf("stored size = %d", file.Size)
		}
		page, err := alice.List(ctx, "")
		if err != nil || len(page.Files) != 1 || page.Files[0] != file {
			t.Fatalf("list after retry: %+v %v", page, err)
		}
		out := filepath.Join(dir, algo.String()+".txt")
		download, stop := context.WithCancel(ctx)
		err = alice.Download(download, file.ID, out, key, func(phase string, done, _ int64) {
			if phase == "Скачивание" && done > 0 {
				stop()
			}
		})
		stop()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled download: %v", err)
		}
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("left a result after cancelling: %v", err)
		}
		if err := alice.Download(ctx, file.ID, out, bytes.Repeat([]byte{29}, 32), nil); !errors.Is(err, container.ErrIntegrity) {
			t.Fatalf("wrong key: %v", err)
		}
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("left a partial result: %v", err)
		}
		if err := alice.Download(ctx, file.ID, out, key, nil); err != nil {
			t.Fatal(err)
		}
		if err := alice.Download(ctx, file.ID, out, key, nil); err == nil {
			t.Fatal("overwrote a destination file")
		}
		got, err := os.ReadFile(out)
		if err != nil || !bytes.Equal(plain, got) {
			t.Fatalf("unexpected result: %v", err)
		}
		if err := alice.Delete(ctx, file.ID); err != nil {
			t.Fatal(err)
		}
	}
	other, err := New(testHTTP.URL, "", 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.Login(ctx, credentials); err != nil {
		t.Fatal(err)
	}
	oldToken := alice.token
	if err := alice.SignOut(ctx); err != nil || alice.SignedIn() {
		t.Fatalf("logout: %v", err)
	}
	alice.token = oldToken
	var apiErr *APIError
	if _, err := alice.List(ctx, ""); !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("revoked session: %v", err)
	}
	if _, err := other.List(ctx, ""); err != nil {
		t.Fatalf("other session: %v", err)
	}
	testHTTP.Close()
	if err := other.SignOut(ctx); err == nil || other.SignedIn() {
		t.Fatalf("offline logout: %v", err)
	}
}

type loseUploadResponse struct {
	base      http.RoundTripper
	mu        sync.Mutex
	path      string
	confirmed bool
}

func (l *loseUploadResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if r.Method == "PUT" && resp.StatusCode == 201 && l.path == "" {
		l.path = r.URL.Path
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return nil, errors.New("test: lost upload response")
	}
	if r.Method == "HEAD" && resp.StatusCode == 200 && r.URL.Path == l.path {
		l.confirmed = true
	}
	return resp, nil
}
