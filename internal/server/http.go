package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"time"

	"crypto-project/internal/container"
	"crypto-project/internal/protocol"

	"github.com/mattn/go-sqlite3"
)

func (s *Server) routes() {
	s.mux.HandleFunc("POST /v1/register", s.authOperation(s.register))
	s.mux.HandleFunc("POST /v1/login", s.authOperation(s.login))
	s.mux.HandleFunc("POST /v1/logout", s.logout)
	s.mux.HandleFunc("GET /v1/files", s.authenticated(s.list))
	s.mux.HandleFunc("PUT /v1/files/{id}", s.authenticated(s.upload))
	s.mux.HandleFunc("HEAD /v1/files/{id}", s.authenticated(s.head))
	s.mux.HandleFunc("GET /v1/files/{id}", s.authenticated(s.download))
	s.mux.HandleFunc("DELETE /v1/files/{id}", s.authenticated(s.delete))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Second))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func problem(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, protocol.Problem{Code: code, Message: message})
}

func busy(w http.ResponseWriter) {
	busyFor(w, 5)
}

func busyFor(w http.ResponseWriter, seconds int) {
	wait := strconv.Itoa(seconds)
	w.Header().Set("Retry-After", wait)
	problem(w, 429, "busy", "Слишком много запросов. Повторите через "+wait+" с")
}

func missing(w http.ResponseWriter) { problem(w, 404, "missing", "Файл не найден") }

func fileBusy(w http.ResponseWriter) {
	problem(w, 409, "file_busy", "С файлом уже выполняется операция")
}

func (s *Server) failure(w http.ResponseWriter, err error) {
	s.log.Error("операция не выполнена", "request", w.Header().Get("X-Request-ID"), "error", err)
	var databaseError sqlite3.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		problem(w, 408, "timeout", "Время операции истекло")
	case errors.Is(err, syscall.ENOSPC), errors.As(err, &databaseError) && databaseError.Code == sqlite3.ErrFull:
		problem(w, 507, "disk_full", "На сервере закончилось место")
	default:
		problem(w, 503, "storage", "Хранилище временно недоступно")
	}
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, owner int64) {
	var after int64
	limit := 25
	q := r.URL.Query()
	if raw := q.Get("after"); raw != "" {
		var err error
		after, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || after < 0 {
			problem(w, 400, "cursor", "Неверный указатель страницы")
			return
		}
	}
	if raw := q.Get("limit"); raw != "" {
		var err error
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > protocol.MaxPage {
			problem(w, 400, "limit", "Допустимый размер страницы от 1 до 100")
			return
		}
	}
	rows, err := s.db.QueryContext(r.Context(), "SELECT "+fileColumns+
		" FROM files WHERE owner=? AND state='ready' AND seq>? ORDER BY seq LIMIT ?", owner, after, limit+1)
	if err != nil {
		s.failure(w, err)
		return
	}
	defer rows.Close()
	page := protocol.Page{Files: make([]protocol.File, 0, limit)}
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			s.failure(w, err)
			return
		}
		if len(page.Files) == limit {
			page.Next = strconv.FormatInt(after, 10)
			break
		}
		page.Files = append(page.Files, f.view())
		after = f.seq
	}
	if err := rows.Err(); err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, 200, page)
}

func getID(w http.ResponseWriter, r *http.Request) (string, container.ID, bool) {
	text := r.PathValue("id")
	id, valid := protocol.ParseID(text)
	if !valid {
		problem(w, 400, "id", "Неверный идентификатор файла")
	}
	return text, id, valid
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request, owner int64) {
	id, binaryID, ok := getID(w, r)
	if !ok {
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != protocol.MediaType || r.Header.Get("Content-Encoding") != "" {
		problem(w, 415, "media_type", "Ожидается контейнер application/octet-stream")
		return
	}
	name, err := base64.RawURLEncoding.Strict().DecodeString(r.Header.Get(protocol.NameHeader))
	if err != nil || !protocol.ValidName(string(name)) {
		problem(w, 400, "name", "Недопустимое имя файла")
		return
	}
	if r.ContentLength > s.cfg.MaxFile+container.Overhead {
		problem(w, 413, "file_too_large", "Файл превышает лимит сервера")
		return
	}
	f := fileRow{owner: owner, file: protocol.File{ID: id, Name: string(name)}}
	release, ok := s.operations.take(f.diskName(), true)
	if !ok {
		fileBusy(w)
		return
	}
	defer release()
	current, err := s.file(r.Context(), owner, id)
	if err == nil {
		if current.state == "uploading" || current.state == "deleting" {
			fileBusy(w)
		} else {
			problem(w, 409, "id_in_use", "Этот идентификатор уже использован")
		}
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		s.failure(w, err)
		return
	}
	if !takeSlot(s.transfers) {
		busy(w)
		return
	}
	defer func() { <-s.transfers }()
	body := http.MaxBytesReader(w, r.Body, s.cfg.MaxFile+container.Overhead)
	defer body.Close()
	stream := transfer{ctx: r.Context(), control: http.NewResponseController(w), idle: s.cfg.Idle, reader: body}
	var raw [container.HeaderSize]byte
	if _, err := io.ReadFull(stream, raw[:]); err != nil {
		s.badUpload(w, err)
		return
	}
	header, err := container.Parse(raw[:])
	if err != nil || header.ID != binaryID {
		s.badUpload(w, container.ErrFormat)
		return
	}
	if header.PlainSize > s.cfg.MaxFile {
		problem(w, 413, "file_too_large", "Файл превышает лимит сервера")
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != header.Size() {
		s.badUpload(w, container.ErrSize)
		return
	}
	f.file.Size, f.file.PlainSize, f.algorithm = header.Size(), header.PlainSize, header.Algorithm
	if err := s.reserve(r.Context(), f); err != nil {
		switch {
		case errors.Is(err, errQuota):
			problem(w, 507, "quota", "Исчерпана квота хранилища")
		case errors.Is(err, errConflict):
			fileBusy(w)
		default:
			s.failure(w, err)
		}
		return
	}
	if err := s.receive(r.Context(), f, raw[:], stream); err != nil {
		s.rollbackUpload(f)
		s.badUpload(w, err)
		return
	}
	writeJSON(w, 201, f.view())
}

func (s *Server) receive(ctx context.Context, f fileRow, raw []byte, src io.Reader) error {
	name := f.diskName()
	part, err := s.objects.OpenFile(name+".part", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer part.Close()
	if _, err := part.Write(raw); err != nil {
		return err
	}
	if _, err := io.CopyN(part, src, f.file.Size-container.HeaderSize); err != nil {
		return err
	}
	if err := container.RequireEOF(src); err != nil {
		return err
	}
	if err := part.Sync(); err != nil {
		return err
	}
	if err := part.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := renameObject(s.objectDir, s.objectPath, name+".part", name+".bin"); err != nil {
		return err
	}
	if err := syncDirectory(s.objectDir); err != nil {
		return err
	}
	return s.setState(ctx, f, "uploading", "ready", 0)
}

func (s *Server) rollbackUpload(f fileRow) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	current, err := s.file(ctx, f.owner, f.file.ID)
	if err == nil && current.state == "uploading" {
		err = s.cleanupRow(ctx, current)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.log.Error("временная загрузка будет проверена при очистке", "error", err)
	}
}

func (s *Server) badUpload(w http.ResponseWriter, err error) {
	var size *http.MaxBytesError
	var network net.Error
	switch {
	case errors.As(err, &size):
		problem(w, 413, "file_too_large", "Контейнер превышает лимит сервера")
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, container.ErrSize), errors.Is(err, container.ErrFormat):
		problem(w, 400, "container", "Контейнер неполный или имеет неверный формат")
	case errors.As(err, &network) && network.Timeout():
		problem(w, 408, "timeout", "Передача остановилась по тайм-ауту")
	default:
		s.failure(w, err)
	}
}

func (s *Server) getReady(w http.ResponseWriter, r *http.Request, owner int64, id string) (fileRow, bool) {
	f, err := s.file(r.Context(), owner, id)
	switch {
	case errors.Is(err, sql.ErrNoRows), err == nil && f.state == "deleted":
		missing(w)
	case err != nil:
		s.failure(w, err)
	case f.state == "ready":
		return f, true
	default:
		fileBusy(w)
	}
	return f, false
}

func (s *Server) head(w http.ResponseWriter, r *http.Request, owner int64) {
	id, _, ok := getID(w, r)
	if !ok {
		return
	}
	f, ok := s.getReady(w, r, owner, id)
	if !ok {
		return
	}
	info, err := s.objects.Lstat(f.diskName() + ".bin")
	if err != nil || !info.Mode().IsRegular() || info.Size() != f.file.Size {
		s.failure(w, errors.New("данные файла отсутствуют или повреждены"))
		return
	}
	fileHeaders(w, f)
	w.WriteHeader(200)
}

func fileHeaders(w http.ResponseWriter, f fileRow) {
	w.Header().Set("Content-Type", protocol.MediaType)
	w.Header().Set("Content-Length", strconv.FormatInt(f.file.Size, 10))
	w.Header().Set(protocol.NameHeader, base64.RawURLEncoding.EncodeToString([]byte(f.file.Name)))
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, owner int64) {
	id, _, ok := getID(w, r)
	if !ok {
		return
	}
	f, ok := s.getReady(w, r, owner, id)
	if !ok {
		return
	}
	release, ok := s.operations.take(f.diskName(), false)
	if !ok {
		fileBusy(w)
		return
	}
	defer release()
	f, ok = s.getReady(w, r, owner, id)
	if !ok {
		return
	}
	if !takeSlot(s.transfers) {
		busy(w)
		return
	}
	defer func() { <-s.transfers }()
	name := f.diskName() + ".bin"
	info, err := s.objects.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		s.failure(w, errors.New("данные файла отсутствуют или повреждены"))
		return
	}
	file, err := s.objects.Open(name)
	if err != nil {
		s.failure(w, err)
		return
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != f.file.Size {
		s.failure(w, errors.New("файл не соответствует записи БД"))
		return
	}
	fileHeaders(w, f)
	w.WriteHeader(200)
	stream := transfer{ctx: r.Context(), control: http.NewResponseController(w), idle: s.cfg.Idle, writer: w}
	if _, err := io.CopyN(stream, file, f.file.Size); err != nil {
		s.log.Info("скачивание прервано", "request", w.Header().Get("X-Request-ID"), "error", err)
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request, owner int64) {
	id, _, ok := getID(w, r)
	if !ok {
		return
	}
	f, ok := s.getReady(w, r, owner, id)
	if !ok {
		return
	}
	release, ok := s.operations.take(f.diskName(), true)
	if !ok {
		fileBusy(w)
		return
	}
	defer release()
	f, ok = s.getReady(w, r, owner, id)
	if !ok {
		return
	}
	if err := s.setState(r.Context(), f, "ready", "deleting", 0); err != nil {
		s.failure(w, err)
		return
	}
	f.state = "deleting"
	if err := s.cleanupRow(r.Context(), f); err != nil {
		s.failure(w, err)
		return
	}
	w.WriteHeader(204)
}

type transfer struct {
	ctx     context.Context
	control *http.ResponseController
	idle    time.Duration
	reader  io.Reader
	writer  io.Writer
}

func (s transfer) deadline() time.Time {
	idle := time.Now().Add(s.idle)
	if deadline, ok := s.ctx.Deadline(); ok && deadline.Before(idle) {
		return deadline
	}
	return idle
}

func (s transfer) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if err := s.control.SetReadDeadline(s.deadline()); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return s.reader.Read(p)
}

func (s transfer) Write(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if err := s.control.SetWriteDeadline(s.deadline()); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return s.writer.Write(p)
}
