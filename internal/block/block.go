// Package block implements the two block ciphers from variant 35.
package block

import (
	"crypto/cipher"
	"fmt"
)

const Size = 16

type Algorithm byte

const (
	RC6 Algorithm = iota + 1
	Twofish
)

func (a Algorithm) String() string {
	switch a {
	case RC6:
		return "RC6"
	case Twofish:
		return "Twofish"
	default:
		return "неизвестный алгоритм"
	}
}

func (a Algorithm) Valid() bool { return a == RC6 || a == Twofish }

func ValidKeySize(n int) bool { return n == 16 || n == 24 || n == 32 }

func New(algorithm Algorithm, key []byte) (cipher.Block, error) {
	if !ValidKeySize(len(key)) {
		return nil, fmt.Errorf("ключ должен содержать 16, 24 или 32 байта")
	}
	switch algorithm {
	case RC6:
		return newRC6(key), nil
	case Twofish:
		return newTwofish(key), nil
	default:
		return nil, fmt.Errorf("неизвестный алгоритм %d", algorithm)
	}
}

// Both ciphers read all four words before writing any output.
func checkBlock(dst, src []byte) {
	if len(src) < Size || len(dst) < Size {
		panic("block: buffers must contain 16 bytes")
	}
}
