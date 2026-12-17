// Package container defines the binary file format shared by the client and server.
package container

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"crypto-project/internal/block"
)

const (
	HeaderSize   = 72
	TagSize      = sha256.Size
	Overhead     = HeaderSize + TagSize
	MaxPlainSize = 8 << 30
	magic        = "CP35"
	version      = 1
)

var (
	ErrFormat    = errors.New("повреждённый или неподдерживаемый контейнер")
	ErrIntegrity = errors.New("неверный ключ или файл повреждён")
	ErrSize      = errors.New("размер файла изменился или не соответствует заголовку")
	ErrKey       = errors.New("для этого файла нужен ключ другой длины")
)

type ID [16]byte

type Header struct {
	Algorithm block.Algorithm
	KeySize   int
	ID        ID
	PlainSize int64
	salt      [32]byte
	prefix    [8]byte
}

func (h Header) Size() int64 { return h.PlainSize + Overhead }

func (h Header) encode() [HeaderSize]byte {
	var raw [HeaderSize]byte
	copy(raw[:4], magic)
	raw[4], raw[5], raw[6] = version, byte(h.Algorithm), byte(h.KeySize)
	copy(raw[8:24], h.ID[:])
	binary.BigEndian.PutUint64(raw[24:32], uint64(h.PlainSize))
	copy(raw[32:64], h.salt[:])
	copy(raw[64:72], h.prefix[:])
	return raw
}

func Parse(raw []byte) (Header, error) {
	if len(raw) != HeaderSize || string(raw[:4]) != magic || raw[4] != version || raw[7] != 0 {
		return Header{}, ErrFormat
	}
	algo, size, keySize := block.Algorithm(raw[5]), binary.BigEndian.Uint64(raw[24:32]), int(raw[6])
	if !algo.Valid() || !block.ValidKeySize(keySize) || size > MaxPlainSize {
		return Header{}, ErrFormat
	}
	h := Header{Algorithm: algo, KeySize: keySize, PlainSize: int64(size)}
	copy(h.ID[:], raw[8:24])
	copy(h.salt[:], raw[32:64])
	copy(h.prefix[:], raw[64:72])
	return h, nil
}

func (h Header) crypto(key []byte) (cipher.Stream, hash.Hash, error) {
	if len(key) != h.KeySize {
		return nil, nil, ErrKey
	}
	domain := fmt.Sprintf("CP35/v1/%d/%d", h.Algorithm, h.KeySize)
	enc, err := hkdf.Key(sha256.New, key, h.salt[:], domain+"/encryption", h.KeySize)
	if err != nil {
		return nil, nil, err
	}
	defer clear(enc)
	mac, err := hkdf.Key(sha256.New, key, h.salt[:], domain+"/authentication", TagSize)
	if err != nil {
		return nil, nil, err
	}
	defer clear(mac)
	c, err := block.New(h.Algorithm, enc)
	if err != nil {
		return nil, nil, err
	}
	var iv [block.Size]byte
	copy(iv[:], h.prefix[:])
	return cipher.NewCTR(c, iv[:]), hmac.New(sha256.New, mac), nil
}

// Seal reads exactly size bytes and writes the authenticated container.
func Seal(dst io.Writer, src io.Reader, id ID, algo block.Algorithm, key []byte, size int64) error {
	if size < 0 || size > MaxPlainSize {
		return ErrSize
	}
	if !algo.Valid() || !block.ValidKeySize(len(key)) {
		return ErrFormat
	}
	h := Header{Algorithm: algo, KeySize: len(key), ID: id, PlainSize: size}
	rand.Read(h.salt[:])
	rand.Read(h.prefix[:])
	stream, mac, err := h.crypto(key)
	if err != nil {
		return err
	}
	raw := h.encode()
	sink := io.MultiWriter(dst, mac)
	if _, err := sink.Write(raw[:]); err != nil {
		return err
	}
	writer := cipher.StreamWriter{S: stream, W: sink}
	if err := copyExact(writer, src, size); err != nil {
		return err
	}
	if err := RequireEOF(src); err != nil {
		return err
	}
	return write(dst, mac.Sum(nil))
}

// Open checks the entire container before releasing any plaintext to dst.
// src is the client's private, seekable copy of the downloaded container.
func Open(dst io.Writer, src io.ReadSeeker, id ID, key []byte) (Header, error) {
	var raw [HeaderSize]byte
	if err := readExact(src, raw[:]); err != nil {
		return Header{}, err
	}
	h, err := Parse(raw[:])
	if err != nil || h.ID != id {
		return Header{}, ErrFormat
	}
	stream, mac, err := h.crypto(key)
	if err != nil {
		return Header{}, err
	}
	mac.Write(raw[:])
	if err := copyExact(mac, src, h.PlainSize); err != nil {
		return Header{}, err
	}
	var tag [TagSize]byte
	if err := readExact(src, tag[:]); err != nil {
		return Header{}, err
	}
	if err := RequireEOF(src); err != nil {
		return Header{}, err
	}
	if !hmac.Equal(mac.Sum(nil), tag[:]) {
		return Header{}, ErrIntegrity
	}
	if _, err := src.Seek(HeaderSize, io.SeekStart); err != nil {
		return Header{}, err
	}
	reader := cipher.StreamReader{S: stream, R: src}
	if err := copyExact(dst, reader, h.PlainSize); err != nil {
		return Header{}, err
	}
	return h, nil
}

func RequireEOF(r io.Reader) error {
	var b [1]byte
	n, err := io.ReadFull(r, b[:])
	if n != 0 {
		return ErrSize
	}
	if err == io.EOF {
		return nil
	}
	return err
}

func copyExact(w io.Writer, r io.Reader, size int64) error {
	_, err := io.CopyN(w, r, size)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return ErrSize
	}
	return err
}

func readExact(r io.Reader, p []byte) error {
	_, err := io.ReadFull(r, p)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return ErrSize
	}
	return err
}

func write(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}
