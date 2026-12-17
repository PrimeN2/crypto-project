package block

import (
	"encoding/binary"
	"math/bits"
)

// Schneier et al., Twofish: A 128-Bit Block Cipher, section 4.
type twofish struct {
	k [40]uint32
	g [4][256]uint32
}

var qNibbles = [2][4][16]byte{
	{
		{8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4},
		{14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13},
		{11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1},
		{13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10},
	},
	{
		{2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5},
		{1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8},
		{4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15},
		{11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10},
	},
}

var q = func() [2][256]byte {
	var result [2][256]byte
	for n, t := range qNibbles {
		for x := range 256 {
			a, b := byte(x>>4), byte(x&15)
			a, b = a^b, a^((b>>1)|(b&1)<<3)^(a&1)<<3
			a, b = t[0][a], t[1][b]
			a, b = a^b, a^((b>>1)|(b&1)<<3)^(a&1)<<3
			result[n][x] = t[3][b]<<4 | t[2][a]
		}
	}
	return result
}()

var mds = [4][4]byte{
	{0x01, 0xef, 0x5b, 0x5b},
	{0x5b, 0xef, 0xef, 0x01},
	{0xef, 0x5b, 0x01, 0xef},
	{0xef, 0x01, 0xef, 0x5b},
}

var rs = [4][8]byte{
	{0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e},
	{0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5},
	{0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19},
	{0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03},
}

// The reduction byte is the field modulus with its x^8 term removed.
func gfMultiply(a, b, reduction byte) byte {
	var product byte
	for range 8 {
		product ^= a & (0 - (b & 1))
		a = a<<1 ^ (reduction & (0 - (a >> 7)))
		b >>= 1
	}
	return product
}

func mdsColumn(column int, x byte) uint32 {
	var word uint32
	for row := range 4 {
		word |= uint32(gfMultiply(mds[row][column], x, 0x69)) << (8 * row)
	}
	return word
}

func rsWord(chunk []byte) uint32 {
	var word uint32
	for row := range 4 {
		var value byte
		for col := range 8 {
			value ^= gfMultiply(rs[row][col], chunk[col], 0x4d)
		}
		word |= uint32(value) << (8 * row)
	}
	return word
}

func substitute(column int, x byte, words []uint32) byte {
	// Each row gives the four q permutations at a stage of h, from last to first.
	stages := [5][4]byte{
		{1, 0, 1, 0}, // Output permutations
		{0, 0, 1, 1}, // Before XOR with L0
		{0, 1, 0, 1}, // Before XOR with L1
		{1, 1, 0, 0}, // Before XOR with L2
		{1, 0, 0, 1}, // Before XOR with L3
	}
	for i := len(words) - 1; i >= 0; i-- {
		x = q[stages[i+1][column]][x] ^ byte(words[i]>>(8*column))
	}
	return q[stages[0][column]][x]
}

func h(x byte, words []uint32) uint32 {
	var result uint32
	for col := range 4 {
		result ^= mdsColumn(col, substitute(col, x, words))
	}
	return result
}

func newTwofish(key []byte) *twofish {
	c := new(twofish)
	length := len(key) / 8
	even, odd, s := make([]uint32, length), make([]uint32, length), make([]uint32, length)
	for i := range length {
		even[i] = binary.LittleEndian.Uint32(key[8*i:])
		odd[i] = binary.LittleEndian.Uint32(key[8*i+4:])
		s[length-1-i] = rsWord(key[8*i : 8*i+8])
	}
	for i := range 20 {
		a := h(byte(2*i), even)
		b := bits.RotateLeft32(h(byte(2*i+1), odd), 8)
		c.k[2*i] = a + b
		c.k[2*i+1] = bits.RotateLeft32(a+2*b, 9)
	}
	for col := range c.g {
		for x := range c.g[col] {
			c.g[col][x] = mdsColumn(col, substitute(col, byte(x), s))
		}
	}
	clear(even)
	clear(odd)
	clear(s)
	return c
}

func (*twofish) BlockSize() int { return Size }

func (c *twofish) gWord(x uint32) uint32 {
	return c.g[0][byte(x)] ^ c.g[1][byte(x>>8)] ^ c.g[2][byte(x>>16)] ^ c.g[3][byte(x>>24)]
}

func (c *twofish) f(a, b uint32, round int) (uint32, uint32) {
	t0 := c.gWord(a)
	t1 := c.gWord(bits.RotateLeft32(b, 8))
	return t0 + t1 + c.k[8+2*round], t0 + 2*t1 + c.k[9+2*round]
}

func (c *twofish) Encrypt(dst, src []byte) {
	checkBlock(dst, src)
	a := binary.LittleEndian.Uint32(src) ^ c.k[0]
	b := binary.LittleEndian.Uint32(src[4:]) ^ c.k[1]
	x := binary.LittleEndian.Uint32(src[8:]) ^ c.k[2]
	d := binary.LittleEndian.Uint32(src[12:]) ^ c.k[3]

	for round := range 16 {
		f0, f1 := c.f(a, b, round)
		a, b, x, d = bits.RotateLeft32(x^f0, -1), bits.RotateLeft32(d, 1)^f1, a, b
	}

	binary.LittleEndian.PutUint32(dst, x^c.k[4])
	binary.LittleEndian.PutUint32(dst[4:], d^c.k[5])
	binary.LittleEndian.PutUint32(dst[8:], a^c.k[6])
	binary.LittleEndian.PutUint32(dst[12:], b^c.k[7])
}

func (c *twofish) Decrypt(dst, src []byte) {
	checkBlock(dst, src)
	x := binary.LittleEndian.Uint32(src) ^ c.k[4]
	d := binary.LittleEndian.Uint32(src[4:]) ^ c.k[5]
	a := binary.LittleEndian.Uint32(src[8:]) ^ c.k[6]
	b := binary.LittleEndian.Uint32(src[12:]) ^ c.k[7]

	for round := 15; round >= 0; round-- {
		f0, f1 := c.f(x, d, round)
		a, b, x, d = x, d, bits.RotateLeft32(a, 1)^f0, bits.RotateLeft32(b^f1, -1)
	}

	binary.LittleEndian.PutUint32(dst, a^c.k[0])
	binary.LittleEndian.PutUint32(dst[4:], b^c.k[1])
	binary.LittleEndian.PutUint32(dst[8:], x^c.k[2])
	binary.LittleEndian.PutUint32(dst[12:], d^c.k[3])
}
