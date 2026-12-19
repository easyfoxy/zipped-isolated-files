// Package zcrypt implements the ZIF cryptography: the key file format,
// the password key derivation (scrypt + HKDF-SHA256) and the streaming .zif
// vault format sealed with AES-256-GCM.
//
// Everything is built from the Go standard library (crypto/aes, crypto/cipher,
// crypto/hmac, crypto/sha256). scrypt is implemented here from RFC 7914 on top
// of those primitives and is checked against the RFC test vectors by `zif -t`.
//
// This code has not been independently audited.
package zcrypt

const (
	magic     = "ZIF\x01"
	saltLen   = 16
	chunkSize = 64 * 1024
	tagLen    = 16
	nonceLen  = 12

	// scrypt cost: N = 2^kdfLog, r = 8, p = 1 (memory = 128 * r * N bytes).
	kdfLogDefault = 16 // 64 MiB
	kdfMinLog     = 14
	kdfMaxLog     = 20
	kdfR          = 8
	kdfP          = 1

	secretLen = 32 // bytes of random secret in a key file
	keyIDLen  = 4  // bytes of key ID stored in the vault header
	sumLen    = 32 // bytes of SHA-256 trailer at the end of the vault

	headerLen = len(magic) + 1 + saltLen + keyIDLen

	VaultExt   = ".zif"
	KeyExt     = ".zifkey.txt"
	keyBegin   = "-----BEGIN ZIF KEY-----"
	KeyEnd     = "-----END ZIF KEY-----"
	keyVersion = "1"

	kdfInfo   = "ZIF v1 AES-256-GCM key"
	keyIDInfo = "ZIF v1 key id\x00"
)
