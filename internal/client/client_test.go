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
	"strings"
	"sync/atomic"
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
	data := filepath.Join(dir, "server")
	service, err := server.Open(server.DefaultConfig(data), nil)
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
	bob, err := New(testHTTP.URL, "", 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, account := range []struct {
		api   *Client
		login string
	}{{alice, "test-alice"}, {bob, "test-bob"}} {
		credentials := protocol.Credentials{Login: account.login, Password: "demo-password"}
		if err := account.api.Register(ctx, credentials); err != nil {
			t.Fatal(err)
		}
		credentials.Login = strings.ToUpper(credentials.Login)
		if err := account.api.Login(ctx, credentials); err != nil {
			t.Fatal(err)
		}
		if got := account.api.ActiveLogin(); got != account.login {
			t.Fatalf("active login = %q, want %q", got, account.login)
		}
	}
	if err := alice.Login(ctx, protocol.Credentials{Login: "test-bob", Password: "wrong-password"}); status(err) != 401 {
		t.Fatalf("failed account switch: %v", err)
	}
	if got := alice.ActiveLogin(); got != "test-alice" {
		t.Fatalf("active login after failed switch = %q", got)
	}

	// Simulate a response lost after the server committed a successful upload.
	originalTransport := alice.http.Transport
	defer originalTransport.(*http.Transport).CloseIdleConnections()
	alice.http.Transport = &loseUploadResponse{base: originalTransport}
	source := filepath.Join(dir, "пример с пробелами.txt")
	plain := bytes.Repeat([]byte("Привет\n"), 32768)
	if err := os.WriteFile(source, plain, 0600); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{27}, 32)
	for _, algo := range []block.Algorithm{block.RC6, block.Twofish} {
		file, err := alice.Upload(ctx, source, algo, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		if file.Size != int64(len(plain))+container.Overhead {
			t.Fatalf("stored size = %d", file.Size)
		}
		page, err := alice.List(ctx, "")
		if err != nil || len(page.Files) != 1 || page.Files[0] != file {
			t.Fatalf("list after retry: %+v %v", page, err)
		}
		foreign, err := bob.List(ctx, "")
		if err != nil || len(foreign.Files) != 0 {
			t.Fatalf("foreign list: %+v %v", foreign, err)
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
		if err := bob.Delete(ctx, file.ID); status(err) != 404 {
			t.Fatalf("foreign delete: %v", err)
		}
		onDisk, err := os.ReadDir(filepath.Join(data, "objects"))
		if err != nil || len(onDisk) != 1 || !strings.HasSuffix(onDisk[0].Name(), ".bin") {
			t.Fatalf("unexpected stored files: %v %v", onDisk, err)
		}
		ciphertext, err := os.ReadFile(filepath.Join(data, "objects", onDisk[0].Name()))
		if err != nil || bytes.Contains(ciphertext, plain[:64]) {
			t.Fatalf("possible stored plaintext: %v", err)
		}
		if err := alice.Delete(ctx, file.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func status(err error) int {
	var api *APIError
	if errors.As(err, &api) {
		return api.Status
	}
	return 0
}

type loseUploadResponse struct {
	base http.RoundTripper
	lost atomic.Bool
}

func (l *loseUploadResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.base.RoundTrip(r)
	if err == nil && r.Method == "PUT" && resp.StatusCode == 201 && !l.lost.Swap(true) {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return nil, errors.New("test: lost upload response")
	}
	return resp, err
}
