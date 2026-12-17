package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"crypto-project/internal/container"
	"crypto-project/internal/protocol"
)

type Client struct {
	base    string
	http    *http.Client
	maxFile int64
	mu      sync.RWMutex
	token   string
	login   string
}

type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Message }

func New(address, caFile string, maxFile int64) (*Client, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("введите адрес сервера, например http://127.0.0.1:8080")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, errors.New("для сетевого сервера укажите адрес https://")
	}
	if maxFile < 0 || maxFile > container.MaxPlainSize {
		return nil, errors.New("недопустимый лимит файла")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		file, err := openRegular(caFile)
		if err != nil {
			return nil, fmt.Errorf("сертификат: %w", err)
		}
		pem, err := io.ReadAll(io.LimitReader(file, 1<<20))
		file.Close()
		if err != nil {
			return nil, err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("не удалось прочитать сертификат PEM")
		}
		tlsConfig.RootCAs = roots
	}
	if u.Hostname() == "localhost" && u.Scheme == "http" {
		host := "127.0.0.1"
		if u.Port() != "" {
			host = net.JoinHostPort(host, u.Port())
		}
		u.Host = host
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return idleConn{conn}, nil
		},
		TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 5 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second, ExpectContinueTimeout: time.Second,
		MaxResponseHeaderBytes: 16 << 10, IdleConnTimeout: 10 * time.Second, MaxIdleConns: 4,
		DisableCompression: true,
	}
	httpClient := &http.Client{
		Transport: transport, Timeout: 10 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{base: strings.TrimRight(u.String(), "/"), http: httpClient, maxFile: maxFile}, nil
}

type idleConn struct{ net.Conn }

func (c idleConn) Write(p []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(25 * time.Second)); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) SignedIn() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token != ""
}

func (c *Client) ActiveLogin() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.login
}

func (c *Client) SignOut(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := c.request(ctx, "POST", "/v1/logout", nil, true)
	if err != nil {
		return err
	}
	c.clearSession(req)
	resp, err := c.send(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return responseError(resp)
	}
	return nil
}

func (c *Client) clearSession(req *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if req.Header.Get("Authorization") != "Bearer "+c.token {
		return
	}
	c.token = ""
	c.login = ""
}

func (c *Client) request(ctx context.Context, method, path string, body io.Reader, session bool) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if session {
		c.mu.RLock()
		token := c.token
		c.mu.RUnlock()
		if token == "" {
			return nil, errors.New("сначала войдите в учётную запись")
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func (c *Client) send(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	response, err := c.http.Do(req.WithContext(ctx))
	if err != nil {
		cancel(nil)
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		return nil, fmt.Errorf("не удалось связаться с сервером: %w", err)
	}
	if response.StatusCode == http.StatusUnauthorized && req.Header.Get("Authorization") != "" {
		c.clearSession(req)
	}
	response.Body = &responseBody{ReadCloser: response.Body, ctx: ctx, cancel: cancel}
	return response, nil
}

var errReadIdle = errors.New("сервер перестал передавать данные")

type responseBody struct {
	io.ReadCloser
	ctx    context.Context
	cancel context.CancelCauseFunc
}

func (b *responseBody) Read(p []byte) (int, error) {
	timer := time.AfterFunc(25*time.Second, func() { b.cancel(errReadIdle) })
	defer timer.Stop()
	n, err := b.ReadCloser.Read(p)
	if cause := context.Cause(b.ctx); cause != nil {
		return n, cause
	}
	return n, err
}

func (b *responseBody) Close() error {
	defer b.cancel(nil)
	return b.ReadCloser.Close()
}

func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

func responseError(resp *http.Response) error {
	msg := protocol.Problem{}
	if err := decodeResponse(resp.Body, 4096, &msg); err != nil || msg.Message == "" {
		msg.Message = fmt.Sprintf("Сервер вернул код %d", resp.StatusCode)
	}
	return &APIError{Status: resp.StatusCode, Code: msg.Code, Message: safeText(msg.Message)}
}

func decodeResponse(src io.Reader, limit int64, dst any) error {
	data, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return errors.New("сервер вернул слишком большой ответ")
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("некорректный ответ сервера: %w", err)
	}
	return nil
}

func (c *Client) Register(ctx context.Context, credentials protocol.Credentials) error {
	if err := protocol.ValidateNewPassword(credentials.Password); err != nil {
		return err
	}
	return c.credentials(ctx, "/v1/register", credentials, http.StatusCreated, nil)
}

func (c *Client) Login(ctx context.Context, credentials protocol.Credentials) error {
	var session protocol.Session
	if err := c.credentials(ctx, "/v1/login", credentials, http.StatusOK, &session); err != nil {
		return err
	}
	if len(session.Token) != 43 || session.ExpiresAt <= time.Now().Unix() {
		return errors.New("сервер вернул некорректный сеанс")
	}
	c.mu.Lock()
	c.token = session.Token
	c.login = strings.ToLower(credentials.Login)
	c.mu.Unlock()
	return nil
}

func (c *Client) credentials(ctx context.Context, endpoint string, credentials protocol.Credentials, status int, out any) error {
	if !protocol.ValidCredentials(credentials) {
		return errors.New("логин должен содержать 3–40 латинских букв, цифр или знаков ._-. Пароль — 8–256 байт")
	}
	body, err := json.Marshal(credentials)
	if err != nil {
		return err
	}
	defer clear(body)
	req, err := c.request(ctx, "POST", endpoint, bytes.NewReader(body), false)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.send(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != status {
		return responseError(resp)
	}
	if out != nil {
		return decodeResponse(resp.Body, 4096, out)
	}
	return nil
}

func (c *Client) List(ctx context.Context, after string) (protocol.Page, error) {
	var page protocol.Page
	req, err := c.request(ctx, "GET", "/v1/files?after="+url.QueryEscape(after), nil, true)
	if err != nil {
		return page, err
	}
	resp, err := c.send(req)
	if err != nil {
		return page, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return page, responseError(resp)
	}
	if err := decodeResponse(resp.Body, 512<<10, &page); err != nil {
		return page, err
	}
	for i, f := range page.Files {
		if _, ok := protocol.ParseID(f.ID); !ok || !protocol.ValidName(f.Name) {
			return protocol.Page{}, errors.New("сервер вернул недопустимое имя файла или идентификатор")
		}
		page.Files[i].Path = "/" + f.ID + "/" + f.Name
		page.Files[i].Algorithm = safeText(f.Algorithm)
	}
	return page, nil
}

func (c *Client) Delete(ctx context.Context, id string) error {
	if _, ok := protocol.ParseID(id); !ok {
		return errors.New("неверный идентификатор файла")
	}
	req, err := c.request(ctx, "DELETE", "/v1/files/"+id, nil, true)
	if err != nil {
		return err
	}
	resp, err := c.send(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 {
		return responseError(resp)
	}
	return nil
}
