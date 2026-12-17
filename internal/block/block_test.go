package block

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestAuthorVectors(t *testing.T) {
	zero := strings.Repeat("00", 16)
	vectors := []struct {
		alg            Algorithm
		key, plain, ct string
	}{
		{RC6, zero, zero, "8FC3A53656B1F778C129DF4E9848A41E"},
		{RC6, strings.Repeat("00", 24), zero, "6CD61BCB190B30384E8A3F168690AE82"},
		{RC6, strings.Repeat("00", 32), zero, "8F5FBD0510D15FA893FA3FDA6E857EC2"},
		{RC6, "0123456789ABCDEF0112233445566778899AABBCCDDEEFF01032547698BADCFE", "02132435465768798A9BACBDCEDFE0F1", "C8241816F0D7E48920AD16A1674E5D48"},
		{Twofish, zero, zero, "9F589F5CF6122C32B6BFEC2F2AE8C35A"},
		{Twofish, "0123456789ABCDEFFEDCBA98765432100011223344556677", zero, "CFD1D2E5A9BE9CDF501F13B892BD2248"},
		{Twofish, "0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF", zero, "37527BE0052334B89F0CFCCAE87CFA20"},
		{Twofish, "9F589F5CF6122C32B6BFEC2F2AE8C35A", "D491DB16E7B1C39E86CB086B789F5419", "019F9809DE1711858FAAC3A3BA20FBC3"},
	}
	for _, v := range vectors {
		decode := func(s string) []byte {
			t.Helper()
			decoded, err := hex.DecodeString(s)
			if err != nil {
				t.Fatal(err)
			}
			return decoded
		}
		cipher, err := New(v.alg, decode(v.key))
		if err != nil {
			t.Fatal(err)
		}
		in, want := decode(v.plain), decode(v.ct)
		got := make([]byte, Size)
		cipher.Encrypt(got, in)
		if !bytes.Equal(got, want) {
			t.Errorf("%s %d bits: encrypt = %X, want %X", v.alg, len(v.key)*4, got, want)
		}
		cipher.Decrypt(got, want)
		if !bytes.Equal(got, in) {
			t.Errorf("%s %d bits: decrypt = %X, want %X", v.alg, len(v.key)*4, got, in)
		}
	}
}
