package zcrypt

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"

	"github.com/easyfoxy/zipped-isolated-files/internal/secret"
)

func newAEAD(password, salt []byte, logN uint8, key *KeyConfig) (cipher.AEAD, error) {
	k := deriveKey(password, salt, logN, key.sec)
	defer secret.Wipe(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// chunkNonce is unique for every record of a vault: the record counter plus
// the final flag. The AES key itself is unique per vault (random salt).
func chunkNonce(ctr uint64, final byte) [nonceLen]byte {
	var n [nonceLen]byte
	binary.BigEndian.PutUint64(n[:], ctr)
	n[8] = final
	return n
}

// EncWriter encrypts everything written to it into a vault.
type EncWriter struct {
	out     io.Writer // real destination; receives the SHA-256 trailer on Close
	w       io.Writer // destination plus the running SHA-256 of everything written
	sum     hash.Hash
	aead    cipher.AEAD
	header  []byte // authenticated as additional data in every record
	ctr     uint64
	buf     []byte
	sealBuf []byte
}

// NewEncWriter starts a vault on w. Call Close to finish it.
func NewEncWriter(w io.Writer, password []byte, key *KeyConfig) (*EncWriter, error) {
	return newEncWriter(w, password, key, kdfLogDefault, nil)
}

func newEncWriter(w io.Writer, password []byte, key *KeyConfig, logN uint8, salt []byte) (*EncWriter, error) {
	if salt == nil {
		salt = make([]byte, saltLen)
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return nil, err
		}
	}
	aead, err := newAEAD(password, salt, logN, key)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, headerLen)
	header = append(header, magic...)
	header = append(header, logN)
	header = append(header, salt...)
	header = append(header, key.keyID()...)

	sum := sha256.New()
	mw := io.MultiWriter(w, sum)
	if _, err := mw.Write(header); err != nil {
		return nil, err
	}
	return &EncWriter{
		out: w, w: mw, sum: sum, aead: aead, header: header,
		buf:     make([]byte, 0, chunkSize*2),
		sealBuf: make([]byte, 0, chunkSize+tagLen),
	}, nil
}

func (e *EncWriter) Write(p []byte) (int, error) {
	e.buf = append(e.buf, p...)
	for len(e.buf) > chunkSize {
		if err := e.seal(e.buf[:chunkSize], 0); err != nil {
			return 0, err
		}
		e.buf = e.buf[:copy(e.buf, e.buf[chunkSize:])]
	}
	return len(p), nil
}

// Close writes the last record and the SHA-256 trailer. It does not close the
// underlying writer.
func (e *EncWriter) Close() error {
	err := e.seal(e.buf, 1)
	secret.Wipe(e.buf[:cap(e.buf)])
	e.aead = nil
	if err != nil {
		return err
	}
	_, err = e.out.Write(e.sum.Sum(nil))
	return err
}

func (e *EncWriter) seal(plain []byte, final byte) error {
	n := chunkNonce(e.ctr, final)
	e.ctr++
	sealed := e.aead.Seal(e.sealBuf[:0], n[:], plain, e.header) // ciphertext || tag
	var hdr [5]byte
	hdr[0] = final
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(plain)))
	if _, err := e.w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := e.w.Write(sealed)
	return err
}

// VaultReader gives random access to the decrypted content of a vault.
type VaultReader struct {
	f      *os.File
	aead   cipher.AEAD
	header []byte
	base   int64
	chunks int
	last   int
	size   int64
	cached int
	cur    int
	plain  []byte // cap chunkSize
	ct     []byte // cap chunkSize+tagLen
}

const recordOverhead = 5 + tagLen

// VaultKeyID returns the key ID stored in the header of the vault at path
// (the same value as Key.ID() of the key that made it), so the matching key
// file can be found without the password. It reads only the header.
func VaultKeyID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, headerLen)
	if _, err := io.ReadFull(f, head); err != nil {
		return "", errors.New("file too short, not a zif vault")
	}
	if string(head[:len(magic)]) != magic {
		return "", badMagic(head)
	}
	return hex.EncodeToString(head[headerLen-keyIDLen:]), nil
}

func badMagic(head []byte) error {
	if string(head[:3]) == "E27" {
		return errors.New("this is an E27 vault (experimental edition); this version of ZIF cannot open it")
	}
	return errors.New("not a zif vault (unknown format)")
}

// OpenVault opens a vault and verifies every record before returning.
func OpenVault(path string, password []byte, key *KeyConfig) (*VaultReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var nv *VaultReader
	ok := false
	defer func() {
		if ok {
			return
		}
		if nv != nil {
			nv.Close()
		} else {
			f.Close()
		}
	}()

	head := make([]byte, headerLen)
	if _, err := io.ReadFull(f, head); err != nil {
		return nil, errors.New("file too short, not a zif vault")
	}
	if string(head[:len(magic)]) != magic {
		return nil, badMagic(head)
	}
	logN := head[len(magic)]
	if logN < kdfMinLog || logN > kdfMaxLog {
		return nil, errors.New("vault header is invalid (unsupported KDF memory setting)")
	}
	salt := head[len(magic)+1 : len(magic)+1+saltLen]
	keyID := head[len(magic)+1+saltLen:]
	if err := checkSum(f, head); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(keyID, key.keyID()) != 1 {
		return nil, errors.New("this key file does not belong to this vault (key ID mismatch)")
	}
	aead, err := newAEAD(password, salt, logN, key)
	if err != nil {
		return nil, err
	}
	nv = &VaultReader{
		f: f, aead: aead, header: head, base: int64(len(head)), cached: -1,
		plain: make([]byte, 0, chunkSize), ct: make([]byte, chunkSize+tagLen),
	}
	if err := nv.verify(); err != nil {
		return nil, err
	}
	ok = true
	return nv, nil
}

// checkSum verifies the SHA-256 trailer of the whole file. f must be
// positioned right after the header (head). It needs no password, so a
// damaged or incomplete vault is reported as such before any key work.
func checkSum(f *os.File, head []byte) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	body := st.Size() - sumLen
	if body < int64(len(head)) {
		return errors.New("vault is truncated")
	}
	h := sha256.New()
	h.Write(head)
	if _, err := io.CopyN(h, f, body-int64(len(head))); err != nil {
		return errors.New("vault is truncated")
	}
	var want [sumLen]byte
	if _, err := io.ReadFull(f, want[:]); err != nil {
		return errors.New("vault is truncated")
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), want[:]) != 1 {
		return errors.New("vault is damaged or incomplete (SHA-256 checksum mismatch): " +
			"the file was changed, or the copy/download did not finish")
	}
	return nil
}

func (v *VaultReader) verify() error {
	if _, err := v.f.Seek(v.base, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(v.f, 1<<16)
	var ctr uint64
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return errors.New("vault is truncated")
		}
		final := hdr[0]
		n32 := binary.BigEndian.Uint32(hdr[1:])
		if final > 1 || n32 > chunkSize || (final == 0 && n32 != chunkSize) {
			return errors.New("vault is corrupted")
		}
		n := int(n32)
		rec := v.ct[:n+tagLen]
		if _, err := io.ReadFull(r, rec); err != nil {
			return errors.New("vault is truncated")
		}
		nonce := chunkNonce(ctr, final)
		pt, err := v.aead.Open(v.plain[:0], nonce[:], rec, v.header)
		secret.Wipe(pt)
		secret.Wipe(rec)
		if err != nil {
			return errors.New("wrong password (the vault file is intact and the key file matches), or the vault was deliberately modified")
		}
		ctr++
		if final == 1 {
			v.last = n
			break
		}
	}
	var trailer [sumLen]byte
	if _, err := io.ReadFull(r, trailer[:]); err != nil {
		return errors.New("vault is truncated")
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return errors.New("unexpected data after end of vault")
	}
	v.chunks = int(ctr)
	v.size = int64(v.chunks-1)*chunkSize + int64(v.last)
	return nil
}

func (v *VaultReader) load(idx int) error {
	if idx == v.cached {
		return nil
	}
	v.cached = -1
	changed := errors.New("vault changed or became unreadable while extracting")
	off := v.base + int64(idx)*(chunkSize+recordOverhead)
	final, n := byte(0), chunkSize
	if idx == v.chunks-1 {
		final, n = 1, v.last
	}
	var hdr [5]byte
	if _, err := v.f.ReadAt(hdr[:], off); err != nil {
		return changed
	}
	if hdr[0] != final || int(binary.BigEndian.Uint32(hdr[1:])) != n {
		return changed
	}
	rec := v.ct[:n+tagLen]
	if _, err := v.f.ReadAt(rec, off+5); err != nil {
		return changed
	}
	nonce := chunkNonce(uint64(idx), final)
	pt, err := v.aead.Open(v.plain[:0], nonce[:], rec, v.header)
	secret.Wipe(rec)
	if err != nil {
		return changed
	}
	v.plain = pt
	v.cached, v.cur = idx, n
	return nil
}

// ReadAt implements io.ReaderAt on the decrypted archive.
func (v *VaultReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	done := 0
	for done < len(p) {
		pos := off + int64(done)
		if pos >= v.size {
			return done, io.EOF
		}
		if err := v.load(int(pos / chunkSize)); err != nil {
			return done, err
		}
		done += copy(p[done:], v.plain[int(pos%chunkSize):v.cur])
	}
	return done, nil
}

// Close wipes the buffers and closes the file.
func (v *VaultReader) Close() error {
	secret.Wipe(v.plain[:cap(v.plain)])
	secret.Wipe(v.ct)
	v.aead = nil
	return v.f.Close()
}

// Size returns the size in bytes of the decrypted archive inside the vault.
func (v *VaultReader) Size() int64 { return v.size }
