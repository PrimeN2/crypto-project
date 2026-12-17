package container

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"crypto-project/internal/block"
)

func TestContainerRoundTrip(t *testing.T) {
	id := ID{7, 9}
	for _, algorithm := range []block.Algorithm{block.RC6, block.Twofish} {
		for _, size := range []int{0, 1, 15, 16, 17, 32767, 32768, 32769} {
			p := make([]byte, size)
			for i := range p {
				p[i] = byte(i * 19)
			}
			key := bytes.Repeat([]byte{0x71}, 24)
			var first, second, result bytes.Buffer
			for _, target := range []*bytes.Buffer{&first, &second} {
				if err := Seal(target, bytes.NewReader(p), id, algorithm, key, int64(size)); err != nil {
					t.Fatal(err)
				}
			}
			if bytes.Equal(first.Bytes(), second.Bytes()) {
				t.Fatal("fresh containers reused the same salt and counter")
			}
			header, err := Open(&result, bytes.NewReader(first.Bytes()), id, key)
			if err != nil || header.Size() != int64(first.Len()) || !bytes.Equal(result.Bytes(), p) {
				t.Fatalf("%s, size %d: round trip failed: %v", algorithm, size, err)
			}
		}
	}
}

func TestRejectedContainersDoNotWritePlaintext(t *testing.T) {
	id, key := ID{7}, make([]byte, 16)
	var original bytes.Buffer
	if err := Seal(&original, bytes.NewBufferString("hello"), id, block.Twofish, key, 5); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{4, 7, 12, 31, 40, HeaderSize, original.Len() - 1} {
		data := bytes.Clone(original.Bytes())
		data[offset] ^= 0x40
		var out bytes.Buffer
		if _, err := Open(&out, bytes.NewReader(data), id, key); err == nil || out.Len() != 0 {
			t.Errorf("tampered offset %d accepted or emitted plaintext", offset)
		}
	}
	tests := []struct {
		data []byte
		key  []byte
		err  error
	}{
		{original.Bytes()[:original.Len()-1], key, ErrSize},
		{append(bytes.Clone(original.Bytes()), 1), key, ErrSize},
		{original.Bytes(), bytes.Repeat([]byte{1}, 16), ErrIntegrity},
		{original.Bytes(), make([]byte, 24), ErrKey},
	}
	for _, tt := range tests {
		var out bytes.Buffer
		_, err := Open(&out, bytes.NewReader(tt.data), id, tt.key)
		if !errors.Is(err, tt.err) || out.Len() != 0 {
			t.Errorf("got %v and %d output bytes, want %v and empty output", err, out.Len(), tt.err)
		}
	}
}

func FuzzHeader(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, HeaderSize))
	var seed bytes.Buffer
	if err := Seal(&seed, bytes.NewReader(nil), ID{}, block.RC6, make([]byte, 16), 0); err != nil {
		f.Fatal(err)
	}
	f.Add(seed.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			return
		}
		_, _ = Open(io.Discard, bytes.NewReader(data), ID{}, make([]byte, 16))
		if len(data) >= HeaderSize {
			h, err := Parse(data[:HeaderSize])
			if err == nil && (h.Size() < Overhead || h.Size() > Overhead+MaxPlainSize) {
				t.Fatal("invalid parsed size")
			}
		}
	})
}
