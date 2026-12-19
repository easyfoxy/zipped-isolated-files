package zcrypt

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type check struct {
	name string
	run  func() (string, error)
}

// SelfTest runs the built-in sanity checks (the same ones as `zif -t`).
func SelfTest() error {
	fmt.Println("ZIF self-test (AES-256-GCM, scrypt, HKDF-SHA256)")
	fmt.Println("(sanity checks only; passing them is NOT a proof of security)")
	fmt.Println()
	checks := []check{
		{"scrypt matches the RFC 7914 test vectors", testScrypt},
		{"HKDF-SHA256 matches the RFC 5869 test vector", testHKDF},
		{"key derivation depends on password, salt and key file", testDerive},
		{"key file round-trip and typo detection", testKeyFile},
		{"vault round-trip, streaming read and tamper rejection", testVault},
		{"speed", testSpeed},
	}
	failed := 0
	for _, c := range checks {
		detail, err := c.run()
		if err != nil {
			fmt.Printf("  [FAIL] %s\n         %v\n", c.name, err)
			failed++
			continue
		}
		fmt.Printf("  [PASS] %s\n", c.name)
		if detail != "" {
			fmt.Printf("         %s\n", detail)
		}
	}
	fmt.Println()
	if failed > 0 {
		return fmt.Errorf("%d self-test check(s) failed", failed)
	}
	fmt.Println("All self-test checks passed.")
	return nil
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func testScrypt() (string, error) {
	cases := []struct {
		pw, salt string
		logN     uint8
		r, p     int
		want     string
	}{
		{"", "", 4, 1, 1,
			"77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442" +
				"fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"},
		{"password", "NaCl", 10, 8, 16,
			"fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162" +
				"2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"},
	}
	for i, c := range cases {
		got := scrypt([]byte(c.pw), []byte(c.salt), c.logN, c.r, c.p, 64)
		if !bytes.Equal(got, mustHex(c.want)) {
			return "", fmt.Errorf("RFC 7914 vector %d does not match", i+1)
		}
	}
	return "2 of 2 vectors match", nil
}

func testHKDF() (string, error) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := mustHex("000102030405060708090a0b0c")
	info := mustHex("f0f1f2f3f4f5f6f7f8f9")
	want := mustHex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
	if !bytes.Equal(hkdfSHA256(ikm, salt, info, 42), want) {
		return "", errors.New("RFC 5869 test case 1 does not match")
	}
	return "", nil
}

func testDerive() (string, error) {
	pw, salt := []byte("pw"), bytes.Repeat([]byte{1}, saltLen)
	secA, secB := bytes.Repeat([]byte{2}, secretLen), bytes.Repeat([]byte{3}, secretLen)
	base := deriveKey(pw, salt, kdfMinLog, secA)
	if !bytes.Equal(base, deriveKey(pw, salt, kdfMinLog, secA)) {
		return "", errors.New("derivation is not deterministic")
	}
	others := map[string][]byte{
		"password":      deriveKey([]byte("px"), salt, kdfMinLog, secA),
		"salt":          deriveKey(pw, bytes.Repeat([]byte{9}, saltLen), kdfMinLog, secA),
		"key file":      deriveKey(pw, salt, kdfMinLog, secB),
		"memory set. N": deriveKey(pw, salt, kdfMinLog+1, secA),
	}
	for what, k := range others {
		if bytes.Equal(k, base) {
			return "", fmt.Errorf("changing the %s did not change the key", what)
		}
	}
	return "", nil
}

func testKeyFile() (string, error) {
	k, err := GenerateKey()
	if err != nil {
		return "", err
	}
	back, err := ParseKey(k.Text())
	if err != nil || back.ID() != k.ID() || !bytes.Equal(back.sec, k.sec) {
		return "", errors.New("a valid key did not parse back identical")
	}
	lines := strings.Split(k.Text(), "\n")
	bad := append([]string(nil), lines...)
	r := []rune(bad[2])
	if r[0] == 'A' {
		r[0] = 'B'
	} else {
		r[0] = 'A'
	}
	bad[2] = string(r)
	if _, err := ParseKey(strings.Join(bad, "\n")); err == nil {
		return "", errors.New("a damaged key was accepted")
	}
	if _, err := ParseKey(strings.Replace(k.Text(), "Version: "+keyVersion, "Version: 3", 1)); err == nil {
		return "", errors.New("a key with another version was accepted")
	}
	if _, err := ParseKey(strings.Replace(k.Text(), KeyEnd, "", 1)); err == nil {
		return "", errors.New("a key without END line was accepted")
	}
	return "valid key parses back identical; damaged, wrong-version and cut keys rejected", nil
}

func sealBytes(plain, pw []byte, key *KeyConfig, logN uint8) ([]byte, error) {
	var buf bytes.Buffer
	w, err := newEncWriter(&buf, pw, key, logN, nil)
	if err != nil {
		return nil, err
	}
	for off := 0; off < len(plain); {
		n := min(7001, len(plain)-off) // odd piece size on purpose
		if _, err := w.Write(plain[off : off+n]); err != nil {
			return nil, err
		}
		off += n
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// fixTrailer returns a copy of v whose SHA-256 trailer matches its content,
// as an attacker who edits the file on purpose would do.
func fixTrailer(v []byte) []byte {
	c := append([]byte(nil), v...)
	if len(c) >= sumLen {
		s := sha256.Sum256(c[:len(c)-sumLen])
		copy(c[len(c)-sumLen:], s[:])
	}
	return c
}

func testVault() (string, error) {
	dir, err := os.MkdirTemp("", "zif-selftest-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "v"+VaultExt)

	pw := []byte("self-test password")
	key, err := GenerateKey()
	if err != nil {
		return "", err
	}
	other, err := GenerateKey()
	if err != nil {
		return "", err
	}
	plain := make([]byte, 3*chunkSize+1234)
	if _, err := io.ReadFull(rand.Reader, plain); err != nil {
		return "", err
	}
	vault, err := sealBytes(plain, pw, key, kdfMinLog)
	if err != nil {
		return "", err
	}

	open := func(data, password []byte, k *KeyConfig) (*VaultReader, error) {
		if err := os.WriteFile(path, data, 0600); err != nil {
			return nil, err
		}
		return OpenVault(path, password, k)
	}

	v, err := open(vault, pw, key)
	if err != nil {
		return "", fmt.Errorf("a good vault was refused: %v", err)
	}
	got := make([]byte, len(plain))
	if n, err := v.ReadAt(got, 0); err != nil && !(err == io.EOF && n == len(plain)) {
		v.Close()
		return "", fmt.Errorf("reading back: %v", err)
	}
	span := make([]byte, 20)
	_, spanErr := v.ReadAt(span, chunkSize-10)
	same := bytes.Equal(got, plain) && v.Size() == int64(len(plain)) &&
		spanErr == nil && bytes.Equal(span, plain[chunkSize-10:chunkSize+10])
	v.Close()
	if !same {
		return "", errors.New("decrypted content differs from the original")
	}

	full := recordOverhead + chunkSize
	finalStart := headerLen + 3*full
	swapped := append([]byte(nil), vault...)
	copy(swapped[headerLen:], vault[headerLen+full:headerLen+2*full])
	copy(swapped[headerLen+full:], vault[headerLen:headerLen+full])
	flip := func(at int) []byte {
		c := append([]byte(nil), vault...)
		c[at] ^= 0x01
		return c
	}
	noFinal := append(append([]byte(nil), vault[:finalStart]...), make([]byte, sumLen)...)

	cases := []struct {
		name string
		data []byte
		pw   []byte
		key  *KeyConfig
		want string
	}{
		{"wrong password", vault, []byte("wrong"), key, "wrong password"},
		{"wrong key file", vault, pw, other, "key ID mismatch"},
		{"flipped byte (trailer not fixed)", flip(headerLen + 100), pw, key, "damaged"},
		{"truncated file", vault[:len(vault)-100], pw, key, "damaged"},
		{"flipped ciphertext bit, trailer recomputed", fixTrailer(flip(headerLen + 100)), pw, key, "wrong password"},
		{"flipped tag bit, trailer recomputed", fixTrailer(flip(finalStart - sumLen)), pw, key, "wrong password"},
		{"changed KDF setting, trailer recomputed", fixTrailer(flip(len(magic))), pw, key, ""},
		{"changed salt, trailer recomputed", fixTrailer(flip(len(magic) + 1)), pw, key, "wrong password"},
		{"swapped records, trailer recomputed", fixTrailer(swapped), pw, key, "wrong password"},
		{"final record removed, trailer recomputed", fixTrailer(noFinal), pw, key, ""},
		{"extra bytes appended", append(append([]byte(nil), vault...), 0), pw, key, "damaged"},
	}
	for _, c := range cases {
		rv, err := open(c.data, c.pw, c.key)
		if err == nil {
			rv.Close()
			return "", fmt.Errorf("accepted: %s", c.name)
		}
		if c.want != "" && !strings.Contains(err.Error(), c.want) {
			return "", fmt.Errorf("%s: got %q, want a message containing %q", c.name, err, c.want)
		}
	}
	return fmt.Sprintf("4 records, content identical; refused %d kinds of damage, tampering and wrong credentials", len(cases)), nil
}

func testSpeed() (string, error) {
	t0 := time.Now()
	deriveKey([]byte("speed"), make([]byte, saltLen), kdfLogDefault, make([]byte, secretLen))
	kdf := time.Since(t0)

	key, err := GenerateKey()
	if err != nil {
		return "", err
	}
	w, err := newEncWriter(io.Discard, []byte("speed"), key, kdfMinLog, nil)
	if err != nil {
		return "", err
	}
	block := make([]byte, 1<<20)
	const mib = 64
	t1 := time.Now()
	for i := 0; i < mib; i++ {
		if _, err := w.Write(block); err != nil {
			return "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	rate := float64(mib) / time.Since(t1).Seconds()
	return fmt.Sprintf("encrypt+authenticate: %.0f MiB/s (single thread); one password guess costs %.2fs and %d MiB of RAM",
		rate, kdf.Seconds(), (128*kdfR<<kdfLogDefault)>>20), nil
}
