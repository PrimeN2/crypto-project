package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"crypto-project/internal/block"
	"crypto-project/internal/container"
	"crypto-project/internal/protocol"
)

type Progress func(phase string, done, total int64)

func openRegular(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("требуется обычный файл")
	}
	file, err := openInput(path)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		file.Close()
		return nil, errors.New("файл изменился при открытии")
	}
	return file, nil
}

func (c *Client) Upload(ctx context.Context, path string, alg block.Algorithm, key []byte, progress Progress) (protocol.File, error) {
	if !c.SignedIn() {
		return protocol.File{}, errors.New("сначала войдите в учётную запись")
	}
	name := filepath.Base(path)
	if !protocol.ValidName(name) {
		return protocol.File{}, errors.New("недопустимое имя файла")
	}
	src, err := openRegular(path)
	if err != nil {
		return protocol.File{}, err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return protocol.File{}, err
	}
	size := info.Size()
	if size > c.maxFile {
		return protocol.File{}, errors.New("файл превышает лимит клиента")
	}
	temp, err := os.CreateTemp("", "cp35-upload-*.enc")
	if err != nil {
		return protocol.File{}, err
	}
	defer removeTemp(temp)
	var id container.ID
	rand.Read(id[:])
	receiver := newProgress(ctx, src, progress, "Шифрование", size)
	if err := container.Seal(temp, receiver, id, alg, key, size); err != nil {
		return protocol.File{}, err
	}
	after, err := src.Stat()
	if err != nil || after.Size() != size || !after.ModTime().Equal(info.ModTime()) {
		return protocol.File{}, errors.New("исходный файл изменился во время чтения")
	}
	file := protocol.File{
		ID: hex.EncodeToString(id[:]), Name: name, Size: size + container.Overhead,
		PlainSize: size, Algorithm: alg.String(),
	}
	file.Path = "/" + file.ID + "/" + file.Name
	return c.sendFile(ctx, temp, file, progress)
}

func (c *Client) sendFile(ctx context.Context, temp *os.File, file protocol.File, progress Progress) (protocol.File, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		err := c.put(ctx, temp, file, progress)
		if err == nil {
			return file, nil
		}
		if ctx.Err() != nil {
			return protocol.File{}, ctx.Err()
		}
		last = err
		var api *APIError
		if errors.As(err, &api) && api.Status != 408 && api.Status != 409 && api.Status != 503 {
			return protocol.File{}, err
		}
		ready, absent := c.checkUpload(ctx, file)
		if ready {
			return file, nil
		}
		if !absent || api != nil && api.Status == 409 {
			break
		}
	}
	return protocol.File{}, fmt.Errorf("загрузка %s: %w. Проверьте этот ID в списке файлов", file.ID, last)
}

func (c *Client) put(ctx context.Context, data *os.File, file protocol.File, progress Progress) error {
	src := io.NewSectionReader(data, 0, file.Size)
	body := newProgress(ctx, src, progress, "Отправка", file.Size)
	req, err := c.request(ctx, "PUT", "/v1/files/"+file.ID, body, true)
	if err != nil {
		return err
	}
	req.ContentLength = file.Size
	req.Header.Set("Expect", "100-continue")
	req.Header.Set("Content-Type", protocol.MediaType)
	req.Header.Set(protocol.NameHeader, base64.RawURLEncoding.EncodeToString([]byte(file.Name)))
	resp, err := c.send(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		return responseError(resp)
	}
	var saved protocol.File
	if err := decodeResponse(resp.Body, 4096, &saved); err != nil {
		return err
	}
	if saved != file {
		return errors.New("сервер вернул другие сведения о загруженном файле")
	}
	return nil
}

func (c *Client) checkUpload(parent context.Context, f protocol.File) (ready, absent bool) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	for range 4 {
		req, err := c.request(ctx, "HEAD", "/v1/files/"+f.ID, nil, true)
		if err != nil {
			return false, false
		}
		resp, err := c.send(req)
		if err != nil {
			return false, false
		}
		resp.Body.Close()
		switch resp.StatusCode {
		case 200:
			name := base64.RawURLEncoding.EncodeToString([]byte(f.Name))
			return resp.ContentLength == f.Size && resp.Header.Get(protocol.NameHeader) == name, false
		case 404:
			return false, true
		case 409:
			select {
			case <-ctx.Done():
				return false, false
			case <-time.After(250 * time.Millisecond):
			}
		default:
			return false, false
		}
	}
	return false, false
}

func (c *Client) Download(ctx context.Context, id, destination string, key []byte, progress Progress) error {
	binaryID, ok := protocol.ParseID(id)
	if !ok {
		return errors.New("неверный идентификатор файла")
	}
	if !block.ValidKeySize(len(key)) {
		return errors.New("ключ должен содержать 16, 24 или 32 байта")
	}
	if destination == "" {
		return errors.New("укажите путь для сохранения")
	}
	destination, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(destination); err == nil {
		if info.IsDir() {
			return fmt.Errorf("указана папка %q. Добавьте к пути имя нового файла", destination)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("по пути %q уже есть символическая ссылка. Выберите другое имя", destination)
		}
		return fmt.Errorf("файл %q уже существует. Выберите другое имя", destination)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	req, err := c.request(ctx, "GET", "/v1/files/"+id, nil, true)
	if err != nil {
		return err
	}
	resp, err := c.send(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return responseError(resp)
	}
	limit := c.maxFile + container.Overhead
	if resp.ContentLength > limit {
		return errors.New("сервер прислал слишком большой файл")
	}
	temp, err := os.CreateTemp("", "cp35-download-*.enc")
	if err != nil {
		return err
	}
	defer removeTemp(temp)
	reader := newProgress(ctx, resp.Body, progress, "Скачивание", resp.ContentLength)
	n, err := io.Copy(temp, io.LimitReader(reader, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return errors.New("сервер прислал слишком большой файл")
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return container.ErrSize
	}
	if _, err := temp.Seek(0, io.SeekStart); err != nil {
		return err
	}

	out, err := os.CreateTemp(filepath.Dir(destination), ".cp35-save-*")
	if err != nil {
		return err
	}
	defer removeTemp(out)
	source := &checkedFile{ctx: ctx, File: temp}
	target := newProgress(ctx, nil, progress, "Проверка и расшифрование", max(0, n-container.Overhead))
	w := progressWriter{target, out}
	if _, err := container.Open(w, source, binaryID, key); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Link(out.Name(), destination); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("во время скачивания путь %q оказался занят. Выберите другое имя", destination)
	} else if err != nil {
		return err
	}
	return nil
}

func removeTemp(f *os.File) {
	f.Close()
	os.Remove(f.Name())
}

type checkedFile struct {
	ctx context.Context
	*os.File
}

func (f *checkedFile) Read(p []byte) (int, error) {
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	return f.File.Read(p)
}

type progressReader struct {
	ctx   context.Context
	src   io.Reader
	fn    Progress
	phase string
	total int64
	done  int64
}

func newProgress(ctx context.Context, src io.Reader, fn Progress, phase string, total int64) *progressReader {
	p := &progressReader{ctx: ctx, src: src, fn: fn, phase: phase, total: total}
	p.advance(0)
	return p
}

func (p *progressReader) advance(n int) {
	p.done += int64(n)
	if p.fn != nil {
		p.fn(p.phase, p.done, p.total)
	}
}

func (p *progressReader) Read(b []byte) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := p.src.Read(b)
	p.advance(n)
	return n, err
}

type progressWriter struct {
	p   *progressReader
	dst io.Writer
}

func (w progressWriter) Write(b []byte) (int, error) {
	if err := w.p.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := w.dst.Write(b)
	w.p.advance(n)
	return n, err
}
