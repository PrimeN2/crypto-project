package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"crypto-project/internal/protocol"

	"golang.org/x/crypto/argon2"
)

const (
	hashMemory     = 19 * 1024
	hashIterations = 2
	hashLanes      = 1
	sessionTTL     = 12 * time.Hour
)

type authLimit struct {
	mu    sync.Mutex
	until time.Time
	count map[string]int
}

func (l *authLimit) reserve(remote string) int {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if !now.Before(l.until) {
		l.until = now.Add(time.Minute)
		l.count = make(map[string]int)
	}
	n, known := l.count[host]
	if n >= 24 || !known && len(l.count) >= 4096 {
		return int((l.until.Sub(now) + time.Second - 1) / time.Second)
	}
	l.count[host] = n + 1
	return 0
}

func readCredentials(w http.ResponseWriter, r *http.Request) (protocol.Credentials, bool) {
	var c protocol.Credentials
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		problem(w, 415, "media_type", "Ожидается application/json")
		return c, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, protocol.JSONLimit))
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			problem(w, 413, "body_too_large", "Запрос слишком большой")
		} else {
			problem(w, 400, "bad_body", "Не удалось прочитать запрос")
		}
		return c, false
	}
	c, ok := decodeCredentials(raw)
	if !ok {
		problem(w, 400, "invalid_credentials", "Логин должен содержать 3–40 латинских букв, цифр или знаков ._-. Пароль должен содержать 8–256 байт")
	}
	c.Login = strings.ToLower(c.Login)
	return c, ok
}

func decodeCredentials(raw []byte) (protocol.Credentials, bool) {
	var c protocol.Credentials
	if !utf8.Valid(raw) {
		return c, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return c, false
	}
	var login, password bool
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return c, false
		}
		switch {
		case token == "login" && !login:
			login = true
			err = d.Decode(&c.Login)
		case token == "password" && !password:
			password = true
			err = d.Decode(&c.Password)
		default:
			return c, false
		}
		if err != nil {
			return c, false
		}
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') {
		return c, false
	}
	_, err = d.Token()
	return c, err == io.EOF && login && password && protocol.ValidCredentials(c)
}

func (s *Server) authOperation(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if retryAfter := s.authLimit.reserve(r.RemoteAddr); retryAfter > 0 {
			busyFor(w, retryAfter)
			return
		}
		if !takeSlot(s.hashing) {
			busy(w)
			return
		}
		defer func() { <-s.hashing }()
		next(w, r)
	}
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	c, ok := readCredentials(w, r)
	if !ok {
		return
	}
	if err := protocol.ValidateNewPassword(c.Password); err != nil {
		problem(w, 400, "invalid_credentials", err.Error())
		return
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	hash := argon2.IDKey([]byte(c.Password), salt, hashIterations, hashMemory, hashLanes, 32)
	defer clear(hash)
	result, err := s.db.ExecContext(r.Context(), `
INSERT INTO users(login,salt,password_hash,memory_kib,iterations,lanes)
SELECT ?,?,?,?,?,? WHERE (SELECT count(*) FROM users)<10000`,
		c.Login, salt, hash, hashMemory, hashIterations, hashLanes)
	if uniqueError(err) {
		problem(w, 409, "login_exists", "Этот логин уже занят")
		return
	}
	if err != nil {
		s.failure(w, err)
		return
	}
	n, err := result.RowsAffected()
	if err != nil {
		s.failure(w, err)
		return
	}
	if n == 0 {
		problem(w, 507, "user_limit", "Достигнут лимит числа пользователей")
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	c, ok := readCredentials(w, r)
	if !ok {
		return
	}
	var owner int64
	var salt, expected []byte
	var memory, iterations uint32
	var lanes uint8
	err := s.db.QueryRowContext(r.Context(), "SELECT id,salt,password_hash,memory_kib,iterations,lanes FROM users WHERE login=?", c.Login).
		Scan(&owner, &salt, &expected, &memory, &iterations, &lanes)
	if errors.Is(err, sql.ErrNoRows) {
		salt, expected = make([]byte, 16), make([]byte, 32)
		memory, iterations, lanes = hashMemory, hashIterations, hashLanes
	} else if err != nil {
		s.failure(w, err)
		return
	}
	if len(salt) != 16 || len(expected) != 32 || memory < hashMemory || memory > 64*1024 ||
		iterations < hashIterations || iterations > 4 || lanes < 1 || lanes > 4 {
		s.failure(w, errors.New("повреждены параметры хеша пользователя"))
		return
	}
	actual := argon2.IDKey([]byte(c.Password), salt, iterations, memory, lanes, 32)
	defer clear(actual)
	if subtle.ConstantTimeCompare(actual, expected) != 1 || owner == 0 {
		problem(w, 401, "bad_login", "Неверный логин или пароль")
		return
	}
	var token [32]byte
	rand.Read(token[:])
	digest := sha256.Sum256(token[:])
	expires := time.Now().Add(sessionTTL).Unix()
	if err := s.writeSession(r.Context(), owner, digest, expires); err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, 200, protocol.Session{Token: base64.RawURLEncoding.EncodeToString(token[:]), ExpiresAt: expires})
}

func (s *Server) writeSession(ctx context.Context, owner int64, digest [32]byte, expires int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
DELETE FROM sessions WHERE owner=? AND rowid NOT IN
  (SELECT rowid FROM sessions WHERE owner=? ORDER BY expires DESC, rowid DESC LIMIT 7)`, owner, owner); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO sessions(token_hash,owner,expires) VALUES(?,?,?)",
		digest[:], owner, expires); err != nil {
		return err
	}
	return tx.Commit()
}

type protectedHandler func(http.ResponseWriter, *http.Request, int64)

func sessionHash(r *http.Request) []byte {
	raw, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found || len(raw) != base64.RawURLEncoding.EncodedLen(32) {
		return nil
	}
	var token [32]byte
	n, err := base64.RawURLEncoding.Strict().Decode(token[:], []byte(raw))
	if err != nil || n != len(token) {
		return nil
	}
	digest := sha256.Sum256(token[:])
	return digest[:]
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	digest := sessionHash(r)
	if digest == nil {
		unauthorized(w)
		return
	}
	if _, err := s.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE token_hash=?", digest); err != nil {
		s.failure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) authenticated(next protectedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		digest := sessionHash(r)
		if digest == nil {
			unauthorized(w)
			return
		}
		var owner int64
		err := s.db.QueryRowContext(r.Context(), "SELECT owner FROM sessions WHERE token_hash=? AND expires>?",
			digest, time.Now().Unix()).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) {
			unauthorized(w)
			return
		}
		if err != nil {
			s.failure(w, err)
			return
		}
		next(w, r, owner)
	}
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	problem(w, 401, "session", "Сеанс отсутствует или истёк. Войдите заново")
}
