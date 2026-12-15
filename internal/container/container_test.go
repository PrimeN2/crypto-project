package container

import (
	"bytes"
	"errors"
	"testing"

	"crypto-project/internal/block"
)

func TestContainerRoundTrip(t *testing.T) {
	id, key := ID{7, 9}, bytes.Repeat([]byte{0x71}, 24)
	data := make([]byte, 32769)
	for i := range data {
		data[i] = byte(i * 19)
	}
	for _, algorithm := range []block.Algorithm{block.RC6, block.Twofish} {
		var previous Header
		for i, size := range []int{0, 1, 15, 16, 17, 32767, 32768, 32769} {
			plain := data[:size]
			var sealed, result bytes.Buffer
			if err := Seal(&sealed, bytes.NewReader(plain), id, algorithm, key, int64(size)); err != nil {
				t.Fatal(err)
			}
			header, err := Open(&result, bytes.NewReader(sealed.Bytes()), id, key)
			if err != nil || header.Size() != int64(sealed.Len()) || !bytes.Equal(result.Bytes(), plain) {
				t.Fatalf("%s, size %d: round trip failed: %v", algorithm, size, err)
			}
			if i > 0 && (header.salt == previous.salt || header.prefix == previous.prefix) {
				t.Fatalf("%s, size %d: repeated salt or counter prefix", algorithm, size)
			}
			previous = header
		}
	}
}

func TestRejectedContainersDoNotWritePlaintext(t *testing.T) {
	id, key := ID{7}, make([]byte, 16)
	var original bytes.Buffer
	if err := Seal(&original, bytes.NewBufferString("hello"), id, block.Twofish, key, 5); err != nil {
		t.Fatal(err)
	}
	check := func(name string, data, key []byte, want error) {
		t.Helper()
		var out bytes.Buffer
		_, err := Open(&out, bytes.NewReader(data), id, key)
		if !errors.Is(err, want) || out.Len() != 0 {
			t.Errorf("%s: got %v and %d output bytes, want %v and empty output", name, err, out.Len(), want)
		}
	}
	data := original.Bytes()
	for _, offset := range []int{HeaderSize - 1, HeaderSize, len(data) - 1} {
		damaged := bytes.Clone(data)
		damaged[offset] ^= 1
		check("tampered container", damaged, key, ErrIntegrity)
	}
	check("truncated", data[:len(data)-1], key, ErrSize)
	check("extra byte", append(bytes.Clone(data), 1), key, ErrSize)
	check("wrong key", data, bytes.Repeat([]byte{1}, 16), ErrIntegrity)
	check("wrong key size", data, make([]byte, 24), ErrKey)
}

func FuzzHeader(f *testing.F) {
	seed := Header{Algorithm: block.RC6, KeySize: 16}.encode()
	f.Add(seed[:])
	f.Add([]byte{})
	f.Add(make([]byte, HeaderSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := Parse(data)
		if err == nil && (h.Size() < Overhead || h.Size() > Overhead+MaxPlainSize) {
			t.Fatal("invalid parsed size")
		}
	})
}
