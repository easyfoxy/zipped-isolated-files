package zcrypt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// TestSelfTest runs the built-in checks (the same ones as `zif -t`).
func TestSelfTest(t *testing.T) {
	if err := SelfTest(); err != nil {
		t.Fatal(err)
	}
}

// TestVaultFormatFrozen pins the exact bytes of a vault made from fixed
// inputs. If it fails, the on-disk format changed: old vaults would no longer
// open. Change the expected hash only together with a new magic/version.
//
// The expected values were also produced by an independent Python
// implementation of the format (hashlib.scrypt, HMAC-based HKDF and AES-GCM
// from the `cryptography` package), so they do not just echo this code.
func TestVaultFormatFrozen(t *testing.T) {
	secret := make([]byte, secretLen)
	for i := range secret {
		secret[i] = byte(i)
	}
	key := &KeyConfig{sec: secret}
	salt := make([]byte, saltLen)
	for i := range salt {
		salt[i] = byte(0x40 + i)
	}
	plain := bytes.Repeat([]byte("ZIF format test vector\n"), 4000) // two records

	var buf bytes.Buffer
	w, err := newEncWriter(&buf, []byte("correct horse"), key, kdfMinLog, salt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	const want = "843dd8e07793daf530bd1ad2ef65f098874004dc82f7d937e1e88238688a78f0"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("vault bytes changed:\n got %s\nwant %s", got, want)
	}
	if key.ID() != "9b6ace79" {
		t.Fatalf("key ID changed: %s", key.ID())
	}
}
