package server

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"crypto-project/internal/block"
	"crypto-project/internal/container"
	"crypto-project/internal/protocol"
)

func localRequest(s *Server, method, path, token string, body io.Reader) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, body)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	switch method {
	case "POST":
		r.Header.Set("Content-Type", "application/json")
	case "PUT":
		r.Header.Set("Content-Type", protocol.MediaType)
		r.Header.Set(protocol.NameHeader, base64.RawURLEncoding.EncodeToString([]byte("пример.txt")))
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func testAccount(t *testing.T, s *Server, login string) (string, int64) {
	t.Helper()
	raw, _ := json.Marshal(protocol.Credentials{Login: login, Password: "достаточно длинный пароль"})
	w := localRequest(s, "POST", "/v1/register", "", bytes.NewReader(raw))
	if w.Code != 201 {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	w = localRequest(s, "POST", "/v1/login", "", bytes.NewReader(raw))
	var session protocol.Session
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || session.Token == "" {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	var owner int64
	if err := s.db.QueryRow("SELECT id FROM users WHERE login=?", login).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	return session.Token, owner
}

func testContainer(t *testing.T, id container.ID, algo block.Algorithm, plain string) (string, []byte) {
	t.Helper()
	var sealed bytes.Buffer
	if err := container.Seal(&sealed, strings.NewReader(plain), id, algo, make([]byte, 16), int64(len(plain))); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(id[:]), sealed.Bytes()
}

func TestStorageFailuresAndRestart(t *testing.T) {
	const plain = "Привет\n"
	cfg := DefaultConfig(filepath.Join(t.TempDir(), "data"))
	cfg.MaxFile = 64
	cfg.QuotaPerUser = int64(len(plain)) + 2*container.Overhead
	s, err := Open(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()

	alice, owner := testAccount(t, s, "user-alice")
	bob, _ := testAccount(t, s, "user-bob")
	w := localRequest(s, "GET", "/v1/files", "", nil)
	if w.Code != 401 {
		t.Fatalf("unauthorized: %d", w.Code)
	}
	w = localRequest(s, "POST", "/v1/login", "", strings.NewReader(`{"login":"user-alice","login":"user-bob","password":"password"}`))
	if w.Code != 400 {
		t.Fatalf("duplicate JSON field: %d", w.Code)
	}

	fileID, data := testContainer(t, container.ID{10}, block.RC6, plain)
	path := "/v1/files/" + fileID
	short := io.LimitReader(bytes.NewReader(data), int64(len(data)-1))
	if w := localRequest(s, "PUT", path, alice, short); w.Code != 400 {
		t.Fatalf("truncated upload: %d %s", w.Code, w.Body)
	}
	extra := io.MultiReader(bytes.NewReader(data), strings.NewReader("extra"))
	if w := localRequest(s, "PUT", path, alice, extra); w.Code != 400 {
		t.Fatalf("extra data: %d %s", w.Code, w.Body)
	}
	if w := localRequest(s, "PUT", path, alice, bytes.NewReader(data)); w.Code != 201 {
		t.Fatalf("valid retry after truncation: %d %s", w.Code, w.Body)
	}
	if w := localRequest(s, "PUT", path, alice, bytes.NewReader(data)); w.Code != 409 {
		t.Fatalf("duplicate ID: %d %s", w.Code, w.Body)
	}
	otherID, quotaFile := testContainer(t, container.ID{9}, block.RC6, plain)
	if w := localRequest(s, "PUT", "/v1/files/"+otherID, alice, bytes.NewReader(quotaFile)); w.Code != 507 {
		t.Fatalf("quota: %d %s", w.Code, w.Body)
	}

	w = localRequest(s, "GET", "/v1/files", bob, nil)
	var page protocol.Page
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Files) != 0 {
		t.Fatalf("foreign list: %d %s", w.Code, w.Body)
	}
	for _, method := range []string{"GET", "HEAD", "DELETE"} {
		if w := localRequest(s, method, path, bob, nil); w.Code != 404 {
			t.Fatalf("foreign file %s: %d", method, w.Code)
		}
	}
	head := localRequest(s, "HEAD", path, alice, nil)
	if head.Code != 200 || head.Header().Get("Content-Length") != strconv.Itoa(len(data)) {
		t.Fatalf("head: %d %v", head.Code, head.Header())
	}

	ctx := t.Context()
	pending := fileRow{owner: owner, algorithm: block.Twofish,
		file: protocol.File{ID: strings.Repeat("b", 32), Name: "pending", Size: container.Overhead}}
	if err := s.reserve(ctx, pending); err != nil {
		t.Fatal(err)
	}
	stored := filepath.Join(cfg.DataDir, "objects", pending.diskName()+".bin")
	if err := os.WriteFile(stored, []byte("unfinished"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stored); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("left incomplete file: %v", err)
	}
	if _, err := s.file(ctx, owner, pending.file.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("left reservation: %v", err)
	}
	if w := localRequest(s, "GET", path, alice, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatalf("after restart: %d %s", w.Code, w.Body)
	}
	hold, ok := s.operations.take(fileRow{owner: owner, file: protocol.File{ID: fileID}}.diskName(), false)
	if !ok {
		t.Fatal("test lock unavailable")
	}
	if w := localRequest(s, "DELETE", path, alice, nil); w.Code != 409 {
		t.Fatalf("delete during download: %d", w.Code)
	}
	hold()
	if w := localRequest(s, "DELETE", path, alice, nil); w.Code != 204 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if w := localRequest(s, "PUT", path, alice, bytes.NewReader(data)); w.Code != 409 {
		t.Fatalf("unexpected resurrection: %d", w.Code)
	}
	if _, err := s.db.Exec("UPDATE sessions SET expires=0"); err != nil {
		t.Fatal(err)
	}
	w = localRequest(s, "GET", "/v1/files", alice, nil)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "Войдите заново") {
		t.Fatalf("expired session: %d %s", w.Code, w.Body)
	}
}

func TestConcurrentRegistration(t *testing.T) {
	s, err := Open(DefaultConfig(filepath.Join(t.TempDir(), "data")), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const body = `{"login":"same","password":"valid-password"}`
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() {
			responses <- localRequest(s, "POST", "/v1/register", "", strings.NewReader(body))
		}()
	}
	created, conflict := <-responses, <-responses
	if created.Code == 409 {
		created, conflict = conflict, created
	}
	if created.Code != 201 || conflict.Code != 409 || !strings.Contains(conflict.Body.String(), "логин уже занят") {
		t.Fatalf("registration responses: %d, %d %s", created.Code, conflict.Code, conflict.Body)
	}
}

func TestUploadWriteFailureReleasesReservation(t *testing.T) {
	cfg := DefaultConfig(filepath.Join(t.TempDir(), "data"))
	cfg.MaxFile, cfg.QuotaPerUser = 0, container.Overhead
	s, err := Open(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	user, owner := testAccount(t, s, "test-storage")
	fileID, data := testContainer(t, container.ID{8}, block.Twofish, "")
	path := "/v1/files/" + fileID
	name := fileRow{owner: owner, file: protocol.File{ID: fileID}}.diskName()
	if err := s.objects.Mkdir(name+".part", 0700); err != nil {
		t.Fatal(err)
	}
	if w := localRequest(s, "PUT", path, user, bytes.NewReader(data)); w.Code != 503 {
		t.Fatalf("write failure: %d %s", w.Code, w.Body)
	}
	if w := localRequest(s, "PUT", path, user, bytes.NewReader(data)); w.Code != 201 {
		t.Fatalf("valid retry after disk error: %d %s", w.Code, w.Body)
	}
}

func FuzzCredentials(f *testing.F) {
	f.Add([]byte(`{"login":"test","password":"valid-password"}`))
	f.Add([]byte(`{"login":null,"password":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > protocol.JSONLimit {
			return
		}
		if _, ok := decodeCredentials(data); ok && !json.Valid(data) {
			t.Fatal("accepted invalid JSON")
		}
	})
}
