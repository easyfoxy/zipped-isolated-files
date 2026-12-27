# ZIF (Zipped & Isolated Files)

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen?style=flat)](#key-features)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**ZIF** is a command-line tool written in Go that compresses a file or folder and encrypts it into a single `.zif` vault. It uses only the Go standard library: **AES-256-GCM** for authenticated encryption and **scrypt** (memory-hard) for the password, with a separate random **key file** as a second factor.

Every vault verifies itself: it carries a **key ID** in its header and a **SHA-256 trailer** at its end, so a damaged download, a wrong key file and a wrong password each produce a different, precise error message.

> [!NOTE]
> This edition uses standard, well-known primitives only. The experimental edition with the home-made E27 cipher is a separate project ([easyfoxy/zif](https://github.com/easyfoxy/zif)). Vaults of the two are **not** interchangeable.

> [!CAUTION]
> ZIF has **not been independently audited**. The primitives are standard, but the way they are combined (vault format, key file, key derivation) is this project's own. For high-stakes data prefer long-established tools such as [`age`](https://github.com/FiloSottile/age), GnuPG or 7-Zip (AES-256).

---

## Key Features

- **Zero dependencies:** Go standard library only (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`, `archive/zip`, ...). One cross-platform binary. scrypt is implemented in `internal/zcrypt/kdf.go` from RFC 7914 and checked against the RFC test vectors.
- **Two factors, offline:** the vault (`<stem>.zif`) is separate from its random key file (`<stem>.zifkey.txt`). The AES key is derived from the password **and** the key file secret, so without the key file an offline password guess is impossible.
- **Compress, then encrypt:** the archive (Deflate) is encrypted in 64 KiB records, so file names and folder structure are not visible in the vault.
- **Self-verifying vaults:** SHA-256 trailer over the whole file (checked first, no password needed) and a 4-byte key ID that tells a wrong key file from a wrong password.
- **Safe extraction:** every record is verified before any file is written; protection against path traversal (Zip-Slip), symlink following and overwriting existing files; the vault is written atomically, and unfinished output is removed after an error or Ctrl+C (not after a forced kill or power loss).
- **Fast:** AES uses the CPU's AES instructions, hundreds of MiB/s on a single thread.

## How it works

```text
[file/folder] -> [ZIP (Deflate)] -> [64 KiB records] -> [AES-256-GCM] -> [.zif vault]

password --scrypt(N=2^16, r=8, p=1, 64 MiB, random salt)--> pw_key
key file secret (32 random bytes) ---------------------+
                                                       v
                 AES key = HKDF-SHA256(ikm = pw_key, salt = key secret)
```

- The AES key is unique per vault (random 16-byte salt), so the per-record nonces cannot repeat across vaults.
- Nonce of a record = record counter (8 bytes) + final flag (1 byte) + zeros. The counter and the final flag stop reordering and truncation.
- The vault header is authenticated as additional data of every record, so changing the salt, the KDF setting or the key ID breaks decryption.

## Vault Format (v1)

```text
offset   size   field
0        4      magic  "ZIF\x01"
4        1      scrypt cost: log2(N), default 16  (allowed 14..20; r = 8, p = 1)
5        16     salt
21       4      key ID = first 4 bytes of SHA-256("ZIF v1 key id\0" || key secret)
25       ...    records, repeated:  final flag (1) | plaintext length (4, big-endian) | ciphertext | tag (16)
end-32   32     SHA-256 of every byte above
```

- Every record except the last holds exactly 65,536 bytes; the last has the final flag `1`.
- AES key: `HKDF-SHA256(ikm = scrypt(password, salt, N, 8, 1, 32), salt = key secret, info = "ZIF v1 AES-256-GCM key", 32 bytes)`.
- Record nonce (12 bytes): `uint64 big-endian counter (from 0) | final flag | 0x00 0x00 0x00`. Additional data: the 25 header bytes.
- Key file: `-----BEGIN ZIF KEY-----`, `Version: 1`, base64 of 32 random bytes, `Checksum: <key ID>`, `-----END ZIF KEY-----`.

The format is covered by `TestVaultFormatFrozen`, whose expected bytes were also produced by an independent Python implementation, so future versions can stay compatible.

### What happens when a vault is opened

The checks run in this order, so every failure has exactly one meaning:

| #   | Check           | Error message                                                                                                | What it means                                         |
| --- | --------------- | ------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------- |
| 1   | Header          | `file too short, not a zif vault` / `not a zif vault (unknown format)`                                       | Not a ZIF vault                                       |
| 2   | SHA-256 trailer | `vault is damaged or incomplete (SHA-256 checksum mismatch)`                                                 | The file changed, or the copy/download did not finish |
| 3   | Key ID          | `this key file does not belong to this vault (key ID mismatch)`                                              | Wrong key file                                        |
| 4   | AES-GCM tags    | `wrong password (the vault file is intact and the key file matches), or the vault was deliberately modified` | The password is wrong                                 |

Other messages: `password must be at least 4 characters`, `key is corrupted (checksum mismatch, check the copy/paste)`, `refusing to overwrite existing file` (use an empty output folder), `passwords do not match`, `destination must not be inside the source`, `nothing to compress`, `no key file in <folder> matches this vault (key ID ...)`, and `this is an E27 vault (experimental edition)...` when you open a vault of the other edition.

> The SHA-256 trailer detects **accidental** damage only: someone who edits the file on purpose can recompute it. Authenticity is enforced by the AES-GCM tags (covered by the self-test).

## Known Limitations

- **Single-threaded**, and opening a vault reads it twice (a verification pass, then extraction), plus once for the SHA-256 trailer.
- **Passwords and keys in memory:** buffers are wiped where possible, but Go is garbage-collected and the AES key schedule cannot be wiped, so do not rely on this against an attacker who can read your process memory.
- **Minimal password policy:** compressing requires at least 4 characters. Choose a strong passphrase.
- **Metadata:** the vault's total size (and so roughly the size of the archive) is visible.
- **Memory use** is about 64 MiB for the KDF plus a few 64 KiB buffers, regardless of the archive size.

## Installation & Usage

Requires **Go 1.21+**. No third-party packages.

```bash
git clone https://github.com/easyfoxy/zipped-isolated-files.git
cd zipped-isolated-files
go build -o zif ./cmd/zif      # or: make build
```

```
zif -c <source_file_or_dir> -o <output_dir> [-k <key_dir | key_file.txt>]
zif -d <vault.zif | vault_dir> -o <output_dir> [-k <key_file.txt | key_dir>]
zif -t   # run the built-in self-test
```

The password is always asked interactively (hidden while typing). When compressing it must be at least 4 characters.

**Encrypt a folder (recommended: keep the key somewhere else)**

```
./zif -c ./my_documents -o ./vaults -k ./secure_keys
```

Creates `./vaults/<random_hex>.zif` and `./secure_keys/<random_hex>.zifkey.txt` and prints the vault's SHA-256 (same as `sha256sum`) and the key ID.

**Decrypt**

```
./zif -d ./vaults/<random_hex>.zif -o ./restored -k ./secure_keys/<random_hex>.zifkey.txt
```

Omit `-k` for a single vault to paste the `-----BEGIN ZIF KEY-----` block into the terminal. A whole folder of vaults always needs `-k <key_folder>`.

**Self-test**

```
./zif -t
```

Checks scrypt and HKDF against the RFC test vectors, that the key depends on password, salt and key file, key file typo detection, and the vault round trip with 11 kinds of damage, tampering and wrong credentials (including edits with a recomputed trailer, swapped records and a removed final record).

### What is stored

- **Regular files and folders**, with file modification times and the permission bits of folders.
- A **symlink given as the source** is followed (`zif -c link -o out` archives what `link` points to).
- **Symlinks inside a folder, pipes, sockets and devices** are skipped, and the compression ends with `Done (with warnings).` and a list of them.
- If nothing at all can be stored, ZIF stops with `nothing to compress`.

### Opening many vaults at once

```
./zif -d ./vaults -k ./secure_keys -o ./restored
```

The password is asked once. Each vault's key is found by name (`<stem>.zifkey.txt`) or, if renamed, by its key ID. A vault that fails is reported and skipped; the exit code is non-zero if any failed. Everything goes into one output folder and existing files are never overwritten, so two vaults holding the same path conflict.

## Project Layout

```text
cmd/zif/main.go            # entry point: CLI flag parsing only
internal/
  app/                     # compress/decompress workflows, help text
  archive/                 # ZIP creation and safe extraction
  zcrypt/                  # cryptography
    consts.go              # format constants
    kdf.go                 # scrypt (RFC 7914), HKDF (RFC 5869)
    key.go                 # key generation and key file format
    vault.go               # streaming vault writer/reader, AES-256-GCM
    selftest.go            # built-in checks (zif -t)
  term/                    # hidden terminal password input
  secret/                  # memory wiping helper
```

## Development

```bash
make build     # go build -o zif ./cmd/zif
make test      # go test ./...
make vet       # go vet ./...
make fmt       # gofmt
make release   # cross-compile into dist/
```

GitHub Actions runs `gofmt`, `go vet`, `go test` and a build on Linux, Windows and macOS for every push and pull request. `*.zif` and `*.zifkey.txt` are in `.gitignore` on purpose. Never commit vaults or key files.

## License

MIT License, see [LICENSE](LICENSE).
