package block

import (
	"encoding/binary"
	"math/bits"
)

// Rivest et al., The RC6 Block Cipher, version 1.1, section 2 and appendix.
const rc6Rounds = 20

type rc6 struct {
	s [2*rc6Rounds + 4]uint32
}

func newRC6(key []byte) *rc6 {
	c := new(rc6)
	l := make([]uint32, len(key)/4)
	for i := range l {
		l[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	const p32, q32 = 0xb7e15163, 0x9e3779b9
	c.s[0] = p32
	for i := 1; i < len(c.s); i++ {
		c.s[i] = c.s[i-1] + q32
	}

	var a, b uint32
	i, j := 0, 0
	for range 3 * max(len(c.s), len(l)) {
		a = bits.RotateLeft32(c.s[i]+a+b, 3)
		c.s[i] = a
		b = bits.RotateLeft32(l[j]+a+b, int((a+b)&31))
		l[j] = b
		i, j = (i+1)%len(c.s), (j+1)%len(l)
	}
	clear(l)
	return c
}

func (*rc6) BlockSize() int { return Size }

func (c *rc6) Encrypt(dst, src []byte) {
	checkBlock(dst, src)
	a := binary.LittleEndian.Uint32(src)
	b := binary.LittleEndian.Uint32(src[4:]) + c.s[0]
	x := binary.LittleEndian.Uint32(src[8:])
	d := binary.LittleEndian.Uint32(src[12:]) + c.s[1]

	for i := 1; i <= rc6Rounds; i++ {
		t := bits.RotateLeft32(b*(2*b+1), 5)
		u := bits.RotateLeft32(d*(2*d+1), 5)
		a = bits.RotateLeft32(a^t, int(u&31)) + c.s[2*i]
		x = bits.RotateLeft32(x^u, int(t&31)) + c.s[2*i+1]
		a, b, x, d = b, x, d, a
	}

	binary.LittleEndian.PutUint32(dst, a+c.s[2*rc6Rounds+2])
	binary.LittleEndian.PutUint32(dst[4:], b)
	binary.LittleEndian.PutUint32(dst[8:], x+c.s[2*rc6Rounds+3])
	binary.LittleEndian.PutUint32(dst[12:], d)
}

func (c *rc6) Decrypt(dst, src []byte) {
	checkBlock(dst, src)
	a := binary.LittleEndian.Uint32(src) - c.s[2*rc6Rounds+2]
	b := binary.LittleEndian.Uint32(src[4:])
	x := binary.LittleEndian.Uint32(src[8:]) - c.s[2*rc6Rounds+3]
	d := binary.LittleEndian.Uint32(src[12:])

	for i := rc6Rounds; i >= 1; i-- {
		a, b, x, d = d, a, b, x
		u := bits.RotateLeft32(d*(2*d+1), 5)
		t := bits.RotateLeft32(b*(2*b+1), 5)
		x = bits.RotateLeft32(x-c.s[2*i+1], -int(t&31)) ^ u
		a = bits.RotateLeft32(a-c.s[2*i], -int(u&31)) ^ t
	}

	binary.LittleEndian.PutUint32(dst, a)
	binary.LittleEndian.PutUint32(dst[4:], b-c.s[0])
	binary.LittleEndian.PutUint32(dst[8:], x)
	binary.LittleEndian.PutUint32(dst[12:], d-c.s[1])
}
