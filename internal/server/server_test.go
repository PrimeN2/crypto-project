package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto-project/internal/block"
	"crypto-project/internal/container"
	"crypto-project/internal/protocol"

	"golang.org/x/crypto/argon2"
)

func localRequest(s *Server, method, path, token string, body io.Reader, media string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, body)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", media)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func testAccount(t *testing.T, s *Server, login string) protocol.Session {
	t.Helper()
	raw, _ := json.Marshal(protocol.Credentials{Login: login, Password: "достаточно длинный пароль"})
	w := localRequest(s, "POST", "/v1/register", "", bytes.NewReader(raw), "application/json")
	if w.Code != 201 {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	w = localRequest(s, "POST", "/v1/login", "", bytes.NewReader(raw), "application/json")
	var session protocol.Session
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || session.Token == "" {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	return session
}

func testUpload(s *Server, session protocol.Session, id string, body io.Reader) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PUT", "/v1/files/"+id, body)
	r.Header.Set("Authorization", "Bearer "+session.Token)
	r.Header.Set("Content-Type", protocol.MediaType)
	r.Header.Set(protocol.NameHeader, base64.RawURLEncoding.EncodeToString([]byte("пример.txt")))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestStorageFailuresAndRestart(t *testing.T) {
	cfg := DefaultConfig(filepath.Join(t.TempDir(), "data"))
	cfg.MaxFile = 64
	cfg.QuotaPerUser = cfg.MaxFile + container.Overhead
	s, err := Open(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	second, err := Open(cfg, nil)
	if err == nil {
		second.Close()
		t.Fatal("opened the same data directory twice")
	}

	alice := testAccount(t, s, "user-alice")
	bob := testAccount(t, s, "user-bob")
	w := localRequest(s, "GET", "/v1/files", "", nil, "")
	if w.Code != 401 {
		t.Fatalf("unauthorized: %d", w.Code)
	}
	w = localRequest(s, "POST", "/v1/login", "", strings.NewReader(`{"login":"user-alice","login":"user-bob","password":"password"}`), "application/json")
	if w.Code != 400 {
		t.Fatalf("duplicate JSON field: %d", w.Code)
	}
	if w := localRequest(s, "GET", "/v1/files?limit=999", alice.Token, nil, ""); w.Code != 400 {
		t.Fatalf("bad page size: %d", w.Code)
	}

	id := container.ID{10}
	fileID := hex.EncodeToString(id[:])
	var sealed bytes.Buffer
	p := []byte("Привет\n")
	if err := container.Seal(&sealed, bytes.NewReader(p), id, block.RC6, make([]byte, 16), int64(len(p))); err != nil {
		t.Fatal(err)
	}
	data := sealed.Bytes()
	// A reader without Content-Length exercises cleanup after the reservation.
	if w := testUpload(s, alice, fileID, io.LimitReader(bytes.NewReader(data), int64(len(data)-1))); w.Code != 400 {
		t.Fatalf("truncated upload: %d %s", w.Code, w.Body)
	}
	if w := testUpload(s, alice, fileID, io.MultiReader(bytes.NewReader(data), strings.NewReader("extra"))); w.Code != 400 {
		t.Fatalf("extra data: %d %s", w.Code, w.Body)
	}
	if w := testUpload(s, alice, fileID, bytes.NewReader(data)); w.Code != 201 {
		t.Fatalf("valid retry after truncation: %d %s", w.Code, w.Body)
	}
	if w := testUpload(s, alice, fileID, bytes.NewReader(data)); w.Code != 409 {
		t.Fatalf("duplicate ID: %d %s", w.Code, w.Body)
	}
	otherID := container.ID{9}
	var quotaFile bytes.Buffer
	if err := container.Seal(&quotaFile, bytes.NewReader(p), otherID, block.RC6, make([]byte, 16), int64(len(p))); err != nil {
		t.Fatal(err)
	}
	if w := testUpload(s, alice, hex.EncodeToString(otherID[:]), &quotaFile); w.Code != 507 {
		t.Fatalf("quota: %d %s", w.Code, w.Body)
	}
	path := "/v1/files/" + fileID
	for _, method := range []string{"GET", "HEAD", "DELETE"} {
		if w := localRequest(s, method, path, bob.Token, nil, ""); w.Code != 404 {
			t.Fatalf("foreign file %s: %d", method, w.Code)
		}
	}
	head := localRequest(s, "HEAD", path, alice.Token, nil, "")
	if head.Code != 200 || head.Header().Get("Content-Length") != "117" {
		t.Fatalf("head: %d %v", head.Code, head.Header())
	}
	var owner int64
	ctx := context.Background()
	if err := s.db.QueryRow("SELECT id FROM users WHERE login='user-alice'").Scan(&owner); err != nil {
		t.Fatal(err)
	}
	pending := fileRow{owner: owner, file: protocol.File{ID: strings.Repeat("b", 32), Name: "pending", Size: container.Overhead}, algorithm: block.Twofish}
	// Reproduce a dropped process with an upload reserved and renamed before DB commit.
	if _, err := s.db.Exec("INSERT INTO files(owner,id,name,size,plain_size,algorithm,state) VALUES(?,?,?,?,?,?,'uploading')",
		owner, pending.file.ID, pending.file.Name, pending.file.Size, 0, pending.algorithm); err != nil {
		t.Fatal(err)
	}
	stored := filepath.Join(cfg.DataDir, "objects", pending.diskName()+".bin")
	if err := os.WriteFile(stored, []byte("unfinished"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(cfg, nil)
	if err != nil {
		s = nil
		t.Fatal(err)
	}
	s = reopened
	if _, err := os.Stat(stored); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("left incomplete file: %v", err)
	}
	if _, err := s.file(ctx, owner, pending.file.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("left reservation: %v", err)
	}
	if w := localRequest(s, "GET", path, alice.Token, nil, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatalf("after restart: %d %s", w.Code, w.Body)
	}
	hold, ok := s.operations.take(fileRow{owner: owner, file: protocol.File{ID: fileID}}.diskName(), false)
	if !ok {
		t.Fatal("test lock unavailable")
	}
	if w := localRequest(s, "DELETE", path, alice.Token, nil, ""); w.Code != 409 {
		t.Fatalf("delete during download: %d", w.Code)
	}
	hold()
	if w := localRequest(s, "DELETE", path, alice.Token, nil, ""); w.Code != 204 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if w := testUpload(s, alice, fileID, bytes.NewReader(data)); w.Code != 409 {
		t.Fatalf("unexpected resurrection: %d", w.Code)
	}
	if _, err := s.db.Exec("UPDATE sessions SET expires=0"); err != nil {
		t.Fatal(err)
	}
	if w := localRequest(s, "GET", "/v1/files", alice.Token, nil, ""); w.Code != 401 {
		t.Fatalf("expired session: %d", w.Code)
	}
}

func TestConcurrentRegistration(t *testing.T) {
	s, err := Open(DefaultConfig(filepath.Join(t.TempDir(), "data")), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	codes := make(chan int, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			w := localRequest(s, "POST", "/v1/register", "",
				strings.NewReader(`{"login":"same","password":"valid-password"}`), "application/json")
			codes <- w.Code
		}()
	}
	group.Wait()
	close(codes)
	got := make(map[int]int)
	for code := range codes {
		got[code]++
	}
	if got[201] != 1 || got[409] != 1 {
		t.Fatalf("registration responses: %v", got)
	}
}

func TestPasswordLineBreakRegistrationAndLegacyLogin(t *testing.T) {
	s, err := Open(DefaultConfig(filepath.Join(t.TempDir(), "data")), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, password := range []string{"first\nsecond", "first\rsecond", "first\r\nsecond"} {
		raw, err := json.Marshal(protocol.Credentials{Login: "legacy-user", Password: password})
		if err != nil {
			t.Fatal(err)
		}
		w := localRequest(s, "POST", "/v1/register", "", bytes.NewReader(raw), "application/json")
		if w.Code != 400 || !strings.Contains(w.Body.String(), "Пароль должен быть в одной строке") {
			t.Fatalf("registration with line break: %d %s", w.Code, w.Body)
		}
	}
	// Simulate credentials already saved by an earlier release.
	secret := "first\nsecond"
	salt := make([]byte, 16)
	hash := argon2.IDKey([]byte(secret), salt, hashIterations, hashMemory, hashLanes, 32)
	_, err = s.db.Exec("INSERT INTO users(login,salt,password_hash,memory_kib,iterations,lanes) VALUES(?,?,?,?,?,?)",
		"legacy-user", salt, hash, hashMemory, hashIterations, hashLanes)
	if err != nil {
		t.Fatal(err)
	}
	w := localRequest(s, "POST", "/v1/login", "",
		strings.NewReader(`{"login":"legacy-user","password":"first\nsecond"}`), "application/json")
	if w.Code != 200 {
		t.Fatalf("legacy login: %d %s", w.Code, w.Body)
	}
}

func TestAuthRetryAfterMatchesRemainingWindow(t *testing.T) {
	s := &Server{hashing: make(chan struct{}, 2)}
	handler := s.authOperation(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	})
	req := httptest.NewRequest("POST", "/v1/login", nil)
	req.RemoteAddr = "127.0.0.1:20001"
	s.authLimit.count = map[string]int{"127.0.0.1": 24}
	s.authLimit.until = time.Now().Add(34 * time.Second)
	response := httptest.NewRecorder()
	handler(response, req)
	seconds, err := strconv.Atoi(response.Header().Get("Retry-After"))
	if response.Code != 429 || err != nil || seconds < 30 || seconds > 34 {
		t.Fatalf("rate limit: status %d, Retry-After %q", response.Code, response.Header().Get("Retry-After"))
	}
	s.authLimit.until = time.Now().Add(-time.Second)
	response = httptest.NewRecorder()
	handler(response, req)
	if response.Code != 204 || response.Header().Get("Retry-After") != "" {
		t.Fatalf("request after window: status %d, headers %v", response.Code, response.Header())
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
	user := testAccount(t, s, "test-storage")
	var owner int64
	if err := s.db.QueryRow("SELECT id FROM users WHERE login='test-storage'").Scan(&owner); err != nil {
		t.Fatal(err)
	}
	id := container.ID{8}
	fileID := hex.EncodeToString(id[:])
	name := fileRow{owner: owner, file: protocol.File{ID: fileID}}.diskName()
	if err := s.objects.Mkdir(name+".part", 0700); err != nil {
		t.Fatal(err)
	}
	var sealed bytes.Buffer
	if err := container.Seal(&sealed, bytes.NewReader(nil), id, block.Twofish, make([]byte, 16), 0); err != nil {
		t.Fatal(err)
	}
	if w := testUpload(s, user, fileID, bytes.NewReader(sealed.Bytes())); w.Code != 503 {
		t.Fatalf("write failure: %d %s", w.Code, w.Body)
	}
	if w := testUpload(s, user, fileID, bytes.NewReader(sealed.Bytes())); w.Code != 201 {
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
		c, ok := decodeCredentials(data)
		if ok && !protocol.ValidCredentials(c) {
			t.Fatal("accepted invalid credentials")
		}
	})
}
