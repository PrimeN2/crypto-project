// Package protocol describes JSON messages and input limits for the REST API.
package protocol

import (
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"crypto-project/internal/container"
)

const (
	NameHeader     = "X-File-Name"
	JSONLimit      = 4096
	MaxPage        = 100
	DefaultAddress = "127.0.0.1:8080"
	MediaType      = "application/octet-stream"
)

type Credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type Session struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

type File struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Size      int64  `json:"size_bytes"`
	PlainSize int64  `json:"original_size_bytes"`
	Algorithm string `json:"algorithm"`
}

type Page struct {
	Files []File `json:"files"`
	Next  string `json:"next,omitempty"`
}

type Problem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func ParseID(s string) (container.ID, bool) {
	var id container.ID
	if len(s) != 2*len(id) || strings.ToLower(s) != s {
		return id, false
	}
	_, err := hex.Decode(id[:], []byte(s))
	return id, err == nil
}

func ValidName(s string) bool {
	if len(s) == 0 || len(s) > 240 || s == "." || s == ".." ||
		strings.TrimSpace(s) != s || strings.ContainsAny(s, "/\\<>:\"|?*") || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func ValidCredentials(c Credentials) bool {
	if len(c.Login) < 3 || len(c.Login) > 40 || len(c.Password) < 8 ||
		len(c.Password) > 256 || !utf8.ValidString(c.Password) {
		return false
	}
	for _, r := range c.Login {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// ValidateNewPassword keeps new accounts usable from the line-oriented console.
func ValidateNewPassword(password string) error {
	if strings.ContainsAny(password, "\r\n") {
		return errors.New("Пароль должен быть в одной строке")
	}
	return nil
}
