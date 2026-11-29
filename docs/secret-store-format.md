# Secret store format (version 2)

This is the on-disk format of `secrets.store`, written by `pocketops-secrets`
and read by the device. It is a fixed binary layout made of two standard
primitives used in the standard way:

- **Argon2id** (RFC 9106, version 0x13) turns the PIN or passphrase into a key.
- **XChaCha20-Poly1305** (RFC 8439 construction with a 24-byte nonce) encrypts
  the secrets, with authentication.

The implementation is `crates/pocketops-core/src/secrets.rs`. It uses the
RustCrypto `argon2` and `chacha20poly1305` crates.

## Layout

All integers are little-endian.

| Offset | Size | Field | Value |
|---:|---:|---|---|
| 0 | 16 | magic | `POCKETOPS-STORE\0` |
| 16 | 1 | format version | `2` |
| 17 | 1 | KDF id | `1` = Argon2id v0x13 |
| 18 | 4 | `m_cost` | memory in KiB |
| 22 | 4 | `t_cost` | passes |
| 26 | 4 | `p_cost` | lanes |
| 30 | 16 | salt | random per passphrase (see below) |
| 46 | 24 | nonce | random per write |
| 70 | n + 16 | ciphertext and tag | XChaCha20-Poly1305 output |

The header is bytes 0–69 (70 bytes).

## Construction

```
key        = Argon2id(password = passphrase, salt, m_cost, t_cost, p_cost, out = 32 bytes)
ciphertext = XChaCha20-Poly1305.Encrypt(key, nonce, plaintext, aad = header[0..70])
file       = header || ciphertext
```

- **The whole header is associated data.** Changing any field, including
  the KDF costs, salt or nonce, makes decryption fail. An attacker can't
  quietly weaken the parameters.
- **A fresh nonce comes from the OS random number generator on every
  write; a fresh salt on every write sealed with a typed passphrase.** With
  a 24-byte nonce, random nonces are safe under one key. A save sealed with
  a key handed over from an unlock (setup on the device, U5) keeps that
  key's salt and KDF costs, so the same passphrase opens the new file; the
  key itself (32 bytes, with its salt and costs) only ever sits in memory
  and, for up to 60 seconds, in the session keyring between the app and
  setup (SECURITY.md, "One PIN entry").
- **The key and plaintext buffers are zeroized when dropped.**

## Parameters

| | `m_cost` | `t_cost` | `p_cost` |
|---|---|---|---|
| Written | 65536 KiB (64 MiB) | 3 | 1 |
| Accepted minimum | 19456 KiB (19 MiB) | 2 | 1 |
| Accepted maximum | 65536 KiB | 3 | 1 |

The written values fit the CardputerZero's 512 MB of RAM and are above the
OWASP Argon2id minimum.

The reader checks the parameters against these bounds **before** deriving any
key. A crafted file can't make the device allocate unbounded memory or spin.
Files larger than 64 KiB are rejected before parsing.

## Plaintext

UTF-8, one entry per line:

```
pocketops-secrets v1
<name>=<value>
```

- **Names** are 1–64 characters of `a-z`, `0-9`, `_` or `-`.
- **Values** are everything after the first `=`, and can't contain a line
  break.
- **Error messages** never include entry content.

## Errors

| Condition | Error |
|---|---|
| Bad magic, unknown version or KDF id, truncated, or > 64 KiB | `Corrupt` |
| KDF costs above the maximum | `KdfTooExpensive` (checked before derivation) |
| KDF costs below the minimum | `KdfTooWeak` |
| Authentication failure | `WrongPassphrase`. A wrong passphrase and a modified file are indistinguishable by design |

## Threat model notes

- **The store protects tokens at rest on a lost device.** It does not make a
  short PIN strong. Anyone who copies the file can guess a 4–6 digit PIN
  offline; Argon2id only makes each guess cost about 64 MiB and some CPU time.
  Use read-only, revocable tokens, and prefer a passphrase.
- **Why not `age`?** The `age` crate pulled in 190 transitive crates for
  features pocketops doesn't use (P-256 hardware-token and post-quantum
  recipients, translations). That included two RustSec advisories:
  RUSTSEC-2026-0387 in `crypto-bigint` and RUSTSEC-2026-0374 for `basic-toml`.
  This format needs about 20 crates.
