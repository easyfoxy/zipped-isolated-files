package zcrypt

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// KeyConfig is the content of a key file: 32 random bytes that are mixed into
// the encryption key together with the password.
type KeyConfig struct {
	sec []byte
}

// GenerateKey creates a new random key.
func GenerateKey() (*KeyConfig, error) {
	b := make([]byte, secretLen)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return &KeyConfig{sec: b}, nil
}

func (k *KeyConfig) keyID() []byte {
	h := sha256.New()
	h.Write([]byte(keyIDInfo))
	h.Write(k.sec)
	return h.Sum(nil)[:keyIDLen]
}

// ID returns the short hex key ID. It is the "Checksum:" line of the key file
// and is also stored in the header of every vault made with this key, so a
// wrong key file can be recognised before any password work is done.
func (k *KeyConfig) ID() string { return hex.EncodeToString(k.keyID()) }

// Text returns the key file content.
func (k *KeyConfig) Text() string {
	var sb strings.Builder
	sb.WriteString(keyBegin)
	sb.WriteByte('\n')
	sb.WriteString("Version: ")
	sb.WriteString(keyVersion)
	sb.WriteByte('\n')

	enc := base64.StdEncoding.EncodeToString(k.sec)
	for len(enc) > 0 {
		n := min(len(enc), 64)
		sb.WriteString(enc[:n])
		sb.WriteByte('\n')
		enc = enc[n:]
	}

	sb.WriteString("Checksum: ")
	sb.WriteString(k.ID())
	sb.WriteByte('\n')
	sb.WriteString(KeyEnd)
	sb.WriteByte('\n')
	return sb.String()
}

// ParseKey reads a key file. Text outside the BEGIN/END lines is ignored.
func ParseKey(text string) (*KeyConfig, error) {
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	in, ended := false, false
	var b64 strings.Builder
	checksum := ""
loop:
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
		case line == keyBegin:
			in = true
		case !in:
		case line == KeyEnd:
			ended = true
			break loop
		case strings.HasPrefix(line, "Version:"):
			if strings.TrimSpace(strings.TrimPrefix(line, "Version:")) != keyVersion {
				return nil, errors.New("unsupported key version (this key was not made by this version of ZIF)")
			}
		case strings.HasPrefix(line, "Checksum:"):
			checksum = strings.TrimSpace(strings.TrimPrefix(line, "Checksum:"))
		default:
			b64.WriteString(strings.Join(strings.Fields(line), ""))
		}
	}
	if !in {
		return nil, errors.New("key block not found (missing BEGIN line)")
	}
	if !ended {
		return nil, errors.New("key block incomplete (missing END line)")
	}
	payload, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, errors.New("key is corrupted (bad base64, check the copy/paste)")
	}
	if len(payload) != secretLen {
		return nil, errors.New("key is corrupted (wrong length, check the copy/paste)")
	}
	k := &KeyConfig{sec: payload}
	if checksum == "" || !strings.EqualFold(checksum, k.ID()) {
		return nil, errors.New("key is corrupted (checksum mismatch, check the copy/paste)")
	}
	return k, nil
}

// LoadKeyFile reads and checks a key file from disk.
func LoadKeyFile(path string) (*KeyConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read key file: %v", err)
	}
	k, err := ParseKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return k, nil
}
