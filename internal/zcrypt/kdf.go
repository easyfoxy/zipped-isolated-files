package zcrypt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"

	"github.com/easyfoxy/zipped-isolated-files/internal/secret"
)

// deriveKey turns the password, the vault salt and the key file secret into
// the 32-byte AES key of one vault. Both factors are required: the password
// goes through memory-hard scrypt, and the result is then bound to the key
// file secret with HKDF (the secret is the HKDF salt).
func deriveKey(password, salt []byte, logN uint8, keySecret []byte) []byte {
	pw := scrypt(password, salt, logN, kdfR, kdfP, 32)
	k := hkdfSHA256(pw, keySecret, []byte(kdfInfo), 32)
	secret.Wipe(pw)
	return k
}

// pbkdf2SHA256One is PBKDF2-HMAC-SHA256 with a single iteration, which is
// the only form scrypt (RFC 7914) needs.
func pbkdf2SHA256One(password, salt []byte, n int) []byte {
	prf := hmac.New(sha256.New, password)
	out := make([]byte, 0, n+sha256.Size)
	var ctr [4]byte
	for i := uint32(1); len(out) < n; i++ {
		binary.BigEndian.PutUint32(ctr[:], i)
		prf.Reset()
		prf.Write(salt)
		prf.Write(ctr[:])
		out = prf.Sum(out)
	}
	return out[:n]
}

// hkdfSHA256 is HKDF (RFC 5869) with SHA-256.
func hkdfSHA256(ikm, salt, info []byte, n int) []byte {
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)

	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	secret.Wipe(prk)
	return out[:n]
}

// scrypt implements RFC 7914 with N = 2^logN.
func scrypt(password, salt []byte, logN uint8, r, p, dkLen int) []byte {
	n := 1 << logN
	b := pbkdf2SHA256One(password, salt, p*128*r)
	xy := make([]uint32, 64*r)
	v := make([]uint32, 32*r*n)
	for i := 0; i < p; i++ {
		smix(b[i*128*r:(i+1)*128*r], r, n, v, xy)
	}
	dk := pbkdf2SHA256One(password, b, dkLen)
	secret.Wipe(b)
	for i := range v {
		v[i] = 0
	}
	for i := range xy {
		xy[i] = 0
	}
	return dk
}

func smix(b []byte, r, n int, v, xy []uint32) {
	w := 32 * r
	x, y := xy[:w], xy[w:]
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	for i := 0; i < n; i++ {
		copy(v[i*w:(i+1)*w], x)
		blockMix(x, y, r)
	}
	for i := 0; i < n; i++ {
		j := int(x[(2*r-1)*16] & uint32(n-1))
		vj := v[j*w : (j+1)*w]
		for k := range x {
			x[k] ^= vj[k]
		}
		blockMix(x, y, r)
	}
	for i, u := range x {
		binary.LittleEndian.PutUint32(b[4*i:], u)
	}
}

// blockMix is scrypt's BlockMix with Salsa20/8; y is scratch space.
func blockMix(b, y []uint32, r int) {
	var x [16]uint32
	copy(x[:], b[(2*r-1)*16:])
	for i := 0; i < 2*r; i++ {
		for j := range x {
			x[j] ^= b[i*16+j]
		}
		salsa20x8(&x)
		dst := (i/2 + (i&1)*r) * 16
		copy(y[dst:dst+16], x[:])
	}
	copy(b, y[:32*r])
}

func salsa20x8(b *[16]uint32) {
	x := *b
	rl := bits.RotateLeft32
	for i := 0; i < 8; i += 2 {
		x[4] ^= rl(x[0]+x[12], 7)
		x[8] ^= rl(x[4]+x[0], 9)
		x[12] ^= rl(x[8]+x[4], 13)
		x[0] ^= rl(x[12]+x[8], 18)
		x[9] ^= rl(x[5]+x[1], 7)
		x[13] ^= rl(x[9]+x[5], 9)
		x[1] ^= rl(x[13]+x[9], 13)
		x[5] ^= rl(x[1]+x[13], 18)
		x[14] ^= rl(x[10]+x[6], 7)
		x[2] ^= rl(x[14]+x[10], 9)
		x[6] ^= rl(x[2]+x[14], 13)
		x[10] ^= rl(x[6]+x[2], 18)
		x[3] ^= rl(x[15]+x[11], 7)
		x[7] ^= rl(x[3]+x[15], 9)
		x[11] ^= rl(x[7]+x[3], 13)
		x[15] ^= rl(x[11]+x[7], 18)

		x[1] ^= rl(x[0]+x[3], 7)
		x[2] ^= rl(x[1]+x[0], 9)
		x[3] ^= rl(x[2]+x[1], 13)
		x[0] ^= rl(x[3]+x[2], 18)
		x[6] ^= rl(x[5]+x[4], 7)
		x[7] ^= rl(x[6]+x[5], 9)
		x[4] ^= rl(x[7]+x[6], 13)
		x[5] ^= rl(x[4]+x[7], 18)
		x[11] ^= rl(x[10]+x[9], 7)
		x[8] ^= rl(x[11]+x[10], 9)
		x[9] ^= rl(x[8]+x[11], 13)
		x[10] ^= rl(x[9]+x[8], 18)
		x[12] ^= rl(x[15]+x[14], 7)
		x[13] ^= rl(x[12]+x[15], 9)
		x[14] ^= rl(x[13]+x[12], 13)
		x[15] ^= rl(x[14]+x[13], 18)
	}
	for i := range b {
		b[i] += x[i]
	}
}
