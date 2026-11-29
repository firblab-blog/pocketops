//! The encrypted secret store.
//!
//! Tokens live in one file (`~/.config/pocketops/secrets.store`), encrypted
//! with a key derived from a PIN or passphrase. The config only names
//! secrets; this store holds the values, which stay in memory only between
//! unlock and lock.
//!
//! **Construction** (full spec: `docs/secret-store-format.md`):
//! - key = Argon2id(passphrase, salt, m = 64 MiB, t = 3, p = 1), 32 bytes
//!   (RFC 9106)
//! - XChaCha20-Poly1305(key, random 24-byte nonce) over the plaintext, with
//!   the whole file header as associated data, so the KDF parameters, salt
//!   and nonce cannot be altered without detection.
//!
//! **Threat model.** A short PIN only stops casual access: anyone who copies
//! the file can brute-force a 4–6 digit PIN offline, Argon2id only slows that
//! down. The real protection is that every token is read-only and revocable.
//! A longer passphrase raises the cost of offline guessing a lot.
//!
//! **Resource limits.** Argon2 parameters are checked against device limits
//! *before* any key derivation, so a hostile file cannot make the device
//! allocate gigabytes or spin for minutes.
//!
//! **Plaintext** (inside the encryption), one entry per line:
//!
//! ```text
//! pocketops-secrets v1
//! pve=8f1c…
//! kuma=AbC…
//! ```

use std::collections::BTreeMap;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::config::Config;

const MAGIC: &[u8; 16] = b"POCKETOPS-STORE\0";
const FORMAT_VERSION: u8 = 2;
const KDF_ARGON2ID: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
/// Header: magic, version, KDF id, `m_cost`, `t_cost`, `p_cost`, salt, nonce.
const HEADER_LEN: usize = 16 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;
const PAYLOAD_HEADER: &str = "pocketops-secrets v1";
/// Largest store accepted (entries are short tokens; this bounds parsing).
const MAX_FILE_LEN: usize = 64 * 1024;

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost_kib: u32,
    /// Passes.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

/// Parameters used when writing a store: 64 MiB, 3 passes, 1 lane. Fits the
/// CardputerZero's 512 MB and exceeds the OWASP Argon2id minimum.
pub const WRITE_PARAMS: KdfParams = KdfParams {
    m_cost_kib: 64 * 1024,
    t_cost: 3,
    p_cost: 1,
};

/// Bounds accepted when reading a store.
#[derive(Debug, Clone, Copy)]
struct Limits {
    min: KdfParams,
    max: KdfParams,
}

/// Device limits: refuse weaker than OWASP's minimum (19 MiB, 2 passes) and
/// anything costlier than what we write.
const DEVICE_LIMITS: Limits = Limits {
    min: KdfParams {
        m_cost_kib: 19 * 1024,
        t_cost: 2,
        p_cost: 1,
    },
    max: WRITE_PARAMS,
};

/// Errors from the secret store.
#[derive(Debug, thiserror::Error)]
pub enum SecretsError {
    /// Authentication failed: wrong passphrase, or the file was modified.
    #[error("wrong passphrase (or the store file was modified)")]
    WrongPassphrase,
    /// The store's key-derivation cost is above what this device allows.
    #[error(
        "secret store needs {m_cost_kib} KiB / {t_cost} passes to unlock, above the device limit; recreate it with `pocketops-secrets`"
    )]
    KdfTooExpensive {
        /// Memory requested, KiB.
        m_cost_kib: u32,
        /// Passes requested.
        t_cost: u32,
    },
    /// The store's key-derivation cost is below the accepted minimum.
    #[error("secret store uses key-derivation settings below the accepted minimum; recreate it")]
    KdfTooWeak,
    /// The file is not a pocketops store, is a different version, or is
    /// truncated.
    #[error("secret store is corrupt or not a pocketops store: {0}")]
    Corrupt(String),
    /// A secret name breaks the naming rule.
    #[error("secret name `{0}` must be 1-64 characters of a-z, 0-9, `_` or `-`")]
    InvalidName(String),
    /// A secret value contains a line break.
    #[error("secret `{0}` must not contain a line break")]
    InvalidValue(String),
    /// The OS random number generator or a primitive failed.
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
    /// A new or changed passphrase is shorter than the minimum.
    #[error("use at least {min} characters (a passphrase is better than a PIN)")]
    PassphraseTooShort {
        /// Minimum number of characters.
        min: usize,
    },
}

/// Fewest characters a new or changed passphrase may have. Never checked at
/// unlock, so stores made with a shorter PIN before this rule still open.
pub const MIN_PASSPHRASE_CHARS: usize = 8;

/// Check a passphrase that is about to protect a store (new store, or a
/// passphrase change). Counts characters, not bytes.
///
/// # Errors
/// [`SecretsError::PassphraseTooShort`] below [`MIN_PASSPHRASE_CHARS`].
pub fn check_new_passphrase(p: &SecretString) -> Result<(), SecretsError> {
    if p.expose_secret().chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(SecretsError::PassphraseTooShort {
            min: MIN_PASSPHRASE_CHARS,
        });
    }
    Ok(())
}

/// Same rule as config secret names.
fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Parsed, not yet authenticated, file header.
struct Header {
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
}

impl Header {
    fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..16].copy_from_slice(MAGIC);
        out[16] = FORMAT_VERSION;
        out[17] = KDF_ARGON2ID;
        out[18..22].copy_from_slice(&self.params.m_cost_kib.to_le_bytes());
        out[22..26].copy_from_slice(&self.params.t_cost.to_le_bytes());
        out[26..30].copy_from_slice(&self.params.p_cost.to_le_bytes());
        out[30..30 + SALT_LEN].copy_from_slice(&self.salt);
        out[30 + SALT_LEN..].copy_from_slice(&self.nonce);
        out
    }

    fn parse(bytes: &[u8]) -> Result<Self, SecretsError> {
        if bytes.len() < HEADER_LEN + TAG_LEN {
            return Err(SecretsError::Corrupt("file is too short".into()));
        }
        if bytes.len() > MAX_FILE_LEN {
            return Err(SecretsError::Corrupt("file is too large".into()));
        }
        if &bytes[..16] != MAGIC {
            return Err(SecretsError::Corrupt("not a pocketops secret store".into()));
        }
        if bytes[16] != FORMAT_VERSION {
            return Err(SecretsError::Corrupt(format!(
                "unsupported format version {}",
                bytes[16]
            )));
        }
        if bytes[17] != KDF_ARGON2ID {
            return Err(SecretsError::Corrupt(
                "unknown key-derivation function".into(),
            ));
        }
        let u32_at = |i: usize| {
            let mut b = [0u8; 4];
            b.copy_from_slice(&bytes[i..i + 4]);
            u32::from_le_bytes(b)
        };
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[30..30 + SALT_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[30 + SALT_LEN..HEADER_LEN]);
        Ok(Self {
            params: KdfParams {
                m_cost_kib: u32_at(18),
                t_cost: u32_at(22),
                p_cost: u32_at(26),
            },
            salt,
            nonce,
        })
    }
}

/// Check parameters against limits before spending any memory or time.
fn check_limits(p: KdfParams, limits: Limits) -> Result<(), SecretsError> {
    if p.m_cost_kib > limits.max.m_cost_kib
        || p.t_cost > limits.max.t_cost
        || p.p_cost > limits.max.p_cost
    {
        return Err(SecretsError::KdfTooExpensive {
            m_cost_kib: p.m_cost_kib,
            t_cost: p.t_cost,
        });
    }
    if p.m_cost_kib < limits.min.m_cost_kib
        || p.t_cost < limits.min.t_cost
        || p.p_cost < limits.min.p_cost
    {
        return Err(SecretsError::KdfTooWeak);
    }
    Ok(())
}

fn derive_key(
    passphrase: &SecretString,
    salt: &[u8],
    p: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, SecretsError> {
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32))
        .map_err(|e| SecretsError::Crypto(e.to_string()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.expose_secret().as_bytes(), salt, key.as_mut())
        .map_err(|e| SecretsError::Crypto(e.to_string()))?;
    Ok(key)
}

fn copy_secret(s: &SecretString) -> SecretString {
    SecretString::from(s.expose_secret().to_owned())
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::from(*key))
}

/// Version byte at the start of [`StoreKey::to_bytes`].
const STORE_KEY_VERSION: u8 = 1;
/// Length of [`StoreKey::to_bytes`]: version, `m_cost`, `t_cost`, `p_cost`,
/// salt, key.
pub const STORE_KEY_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN + 32;

/// A store's derived key with the salt and KDF parameters it was derived
/// with: enough to open that store, or to seal it again under the same
/// passphrase, without the passphrase. Handed from the app to setup and back
/// so the PIN is typed once (U5); never written to disk. Zeroed on drop;
/// `Debug` shows nothing.
#[derive(Clone)]
pub struct StoreKey {
    params: KdfParams,
    salt: [u8; SALT_LEN],
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

impl StoreKey {
    /// The key as [`STORE_KEY_LEN`] bytes, zeroed on drop.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(STORE_KEY_LEN));
        out.push(STORE_KEY_VERSION);
        out.extend_from_slice(&self.params.m_cost_kib.to_le_bytes());
        out.extend_from_slice(&self.params.t_cost.to_le_bytes());
        out.extend_from_slice(&self.params.p_cost.to_le_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(self.key.as_ref());
        out
    }

    /// A key from [`StoreKey::to_bytes`].
    ///
    /// # Errors
    /// [`SecretsError::Corrupt`] for the wrong length or version.
    pub fn from_bytes(b: &[u8]) -> Result<Self, SecretsError> {
        if b.len() != STORE_KEY_LEN || b[0] != STORE_KEY_VERSION {
            return Err(SecretsError::Corrupt("not a pocketops store key".into()));
        }
        let u32_at = |i: usize| {
            let mut w = [0u8; 4];
            w.copy_from_slice(&b[i..i + 4]);
            u32::from_le_bytes(w)
        };
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&b[13..13 + SALT_LEN]);
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&b[13 + SALT_LEN..]);
        Ok(Self {
            params: KdfParams {
                m_cost_kib: u32_at(1),
                t_cost: u32_at(5),
                p_cost: u32_at(9),
            },
            salt,
            key,
        })
    }
}

/// What a store is sealed with when saved.
#[derive(Debug, Clone)]
pub enum Seal {
    /// A passphrase: a fresh salt, at [`WRITE_PARAMS`].
    Passphrase(SecretString),
    /// A key handed over from an unlock: its salt and parameters, so the
    /// same passphrase keeps opening the store.
    Key(StoreKey),
}

/// Decrypted secrets, held in memory. Values are zeroed when dropped, and
/// `Debug` shows only the names.
#[derive(Default)]
pub struct SecretStore {
    entries: BTreeMap<String, SecretString>,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretStore")
            .field("names", &self.entries.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SecretStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a secret.
    ///
    /// # Errors
    /// [`SecretsError::InvalidName`] or [`SecretsError::InvalidValue`].
    pub fn insert(&mut self, name: &str, value: SecretString) -> Result<(), SecretsError> {
        if !valid_name(name) {
            return Err(SecretsError::InvalidName(name.to_owned()));
        }
        if value.expose_secret().contains(['\n', '\r']) {
            return Err(SecretsError::InvalidValue(name.to_owned()));
        }
        self.entries.insert(name.to_owned(), value);
        Ok(())
    }

    /// Remove a secret. Returns whether it existed.
    pub fn remove(&mut self, name: &str) -> bool {
        self.entries.remove(name).is_some()
    }

    /// Look up a secret by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&SecretString> {
        self.entries.get(name)
    }

    /// Names of the stored secrets, sorted.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Secrets the config references that this store does not hold.
    #[must_use]
    pub fn missing<'c>(&self, cfg: &'c Config) -> Vec<&'c str> {
        cfg.secret_names()
            .filter(|n| !self.entries.contains_key(*n))
            .collect()
    }

    /// Encrypt the store with `passphrase` at [`WRITE_PARAMS`], with a fresh
    /// random salt and nonce.
    ///
    /// # Errors
    /// [`SecretsError::Crypto`] if the OS RNG or a primitive fails.
    pub fn encrypt(&self, passphrase: &SecretString) -> Result<Vec<u8>, SecretsError> {
        self.encrypt_with(passphrase, WRITE_PARAMS)
    }

    fn encrypt_with(
        &self,
        passphrase: &SecretString,
        params: KdfParams,
    ) -> Result<Vec<u8>, SecretsError> {
        self.seal_with(&Seal::Passphrase(copy_secret(passphrase)), params)
            .map(|(bytes, _)| bytes)
    }

    /// Seal the store for saving: with a passphrase (a fresh salt, at
    /// [`WRITE_PARAMS`]) or a handed-over key (its salt and parameters). A
    /// fresh random nonce either way. Returns the file and the key that
    /// opens it.
    ///
    /// # Errors
    /// [`SecretsError::Crypto`] if the OS RNG or a primitive fails.
    pub fn seal(&self, seal: &Seal) -> Result<(Vec<u8>, StoreKey), SecretsError> {
        self.seal_with(seal, WRITE_PARAMS)
    }

    fn seal_with(
        &self,
        seal: &Seal,
        params: KdfParams,
    ) -> Result<(Vec<u8>, StoreKey), SecretsError> {
        let key = match seal {
            Seal::Key(k) => k.clone(),
            Seal::Passphrase(p) => {
                let mut salt = [0; SALT_LEN];
                getrandom::fill(&mut salt).map_err(|e| SecretsError::Crypto(e.to_string()))?;
                StoreKey {
                    params,
                    key: derive_key(p, &salt, params)?,
                    salt,
                }
            }
        };
        let mut plain = Zeroizing::new(String::from(PAYLOAD_HEADER));
        plain.push('\n');
        for (name, value) in &self.entries {
            plain.push_str(name);
            plain.push('=');
            plain.push_str(value.expose_secret());
            plain.push('\n');
        }

        let mut header = Header {
            params: key.params,
            salt: key.salt,
            nonce: [0; NONCE_LEN],
        };
        getrandom::fill(&mut header.nonce).map_err(|e| SecretsError::Crypto(e.to_string()))?;
        let aad = header.to_bytes();
        let ciphertext = cipher(&key.key)
            .encrypt(
                &XNonce::from(header.nonce),
                Payload {
                    msg: plain.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|e| SecretsError::Crypto(e.to_string()))?;

        let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&ciphertext);
        Ok((out, key))
    }

    /// Decrypt a store.
    ///
    /// # Errors
    /// [`SecretsError::WrongPassphrase`] (also for a modified file),
    /// [`SecretsError::KdfTooExpensive`], [`SecretsError::KdfTooWeak`] or
    /// [`SecretsError::Corrupt`].
    pub fn decrypt(bytes: &[u8], passphrase: &SecretString) -> Result<Self, SecretsError> {
        Self::decrypt_with_limits(bytes, passphrase, DEVICE_LIMITS)
    }

    fn decrypt_with_limits(
        bytes: &[u8],
        passphrase: &SecretString,
        limits: Limits,
    ) -> Result<Self, SecretsError> {
        Self::decrypt_keyed_with_limits(bytes, passphrase, limits).map(|(s, _)| s)
    }

    /// [`SecretStore::decrypt`], also returning the key that opened it (to
    /// hand over, so the next process doesn't ask for the PIN again).
    ///
    /// # Errors
    /// As [`SecretStore::decrypt`].
    pub fn decrypt_keyed(
        bytes: &[u8],
        passphrase: &SecretString,
    ) -> Result<(Self, StoreKey), SecretsError> {
        Self::decrypt_keyed_with_limits(bytes, passphrase, DEVICE_LIMITS)
    }

    fn decrypt_keyed_with_limits(
        bytes: &[u8],
        passphrase: &SecretString,
        limits: Limits,
    ) -> Result<(Self, StoreKey), SecretsError> {
        let header = Header::parse(bytes)?;
        check_limits(header.params, limits)?;
        let key = StoreKey {
            params: header.params,
            salt: header.salt,
            key: derive_key(passphrase, &header.salt, header.params)?,
        };
        let store = Self::open(bytes, &header, &key)?;
        Ok((store, key))
    }

    /// Decrypt a store with a handed-over key. The header is checked
    /// against the device limits first, and its salt and parameters must be
    /// the key's: a key for another store fails like a wrong passphrase.
    ///
    /// # Errors
    /// As [`SecretStore::decrypt`].
    pub fn decrypt_with_key(bytes: &[u8], key: &StoreKey) -> Result<Self, SecretsError> {
        Self::decrypt_with_key_limits(bytes, key, DEVICE_LIMITS)
    }

    fn decrypt_with_key_limits(
        bytes: &[u8],
        key: &StoreKey,
        limits: Limits,
    ) -> Result<Self, SecretsError> {
        let header = Header::parse(bytes)?;
        check_limits(header.params, limits)?;
        if header.salt != key.salt || header.params != key.params {
            return Err(SecretsError::WrongPassphrase);
        }
        Self::open(bytes, &header, key)
    }

    fn open(bytes: &[u8], header: &Header, key: &StoreKey) -> Result<Self, SecretsError> {
        let plain = Zeroizing::new(
            cipher(&key.key)
                .decrypt(
                    &XNonce::from(header.nonce),
                    Payload {
                        msg: &bytes[HEADER_LEN..],
                        aad: &bytes[..HEADER_LEN],
                    },
                )
                .map_err(|_| SecretsError::WrongPassphrase)?,
        );
        Self::parse_payload(&plain)
    }

    fn parse_payload(plain: &[u8]) -> Result<Self, SecretsError> {
        let text =
            std::str::from_utf8(plain).map_err(|_| SecretsError::Corrupt("not UTF-8".into()))?;
        let mut lines = text.lines();
        if lines.next() != Some(PAYLOAD_HEADER) {
            return Err(SecretsError::Corrupt("unexpected payload header".into()));
        }
        let mut store = Self::new();
        for (i, line) in lines.enumerate() {
            if line.is_empty() {
                continue;
            }
            // Never echo the line: it holds a secret.
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| SecretsError::Corrupt(format!("entry {} has no `=`", i + 1)))?;
            store.insert(name, SecretString::from(value.to_owned()))?;
        }
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap parameters keep tests fast; production parameters are tested
    /// once. Test limits accept them.
    const TEST_PARAMS: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    const TEST_LIMITS: Limits = Limits {
        min: TEST_PARAMS,
        max: WRITE_PARAMS,
    };

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    fn sample() -> SecretStore {
        let mut s = SecretStore::new();
        s.insert("pve", secret("8f1c-token")).unwrap();
        s.insert("extra", secret("AbC=def")).unwrap();
        s
    }

    fn sealed(pass: &str) -> Vec<u8> {
        sample().encrypt_with(&secret(pass), TEST_PARAMS).unwrap()
    }

    fn open(bytes: &[u8], pass: &str) -> Result<SecretStore, SecretsError> {
        SecretStore::decrypt_with_limits(bytes, &secret(pass), TEST_LIMITS)
    }

    fn keyed(pass: &str) -> (Vec<u8>, StoreKey) {
        let bytes = sealed(pass);
        let (_, key) =
            SecretStore::decrypt_keyed_with_limits(&bytes, &secret(pass), TEST_LIMITS).unwrap();
        (bytes, key)
    }

    #[test]
    fn a_store_key_opens_its_store_without_the_passphrase() {
        let (bytes, key) = keyed("correct horse");
        let s = SecretStore::decrypt_with_key_limits(&bytes, &key, TEST_LIMITS).unwrap();
        assert_eq!(s.get("pve").unwrap().expose_secret(), "8f1c-token");
    }

    #[test]
    fn a_store_key_survives_its_bytes() {
        let (bytes, key) = keyed("correct horse");
        let wire = key.to_bytes();
        assert_eq!(wire.len(), STORE_KEY_LEN);
        let back = StoreKey::from_bytes(&wire).unwrap();
        assert!(SecretStore::decrypt_with_key_limits(&bytes, &back, TEST_LIMITS).is_ok());
    }

    #[test]
    fn malformed_key_bytes_are_refused() {
        let (_, key) = keyed("correct horse");
        let wire = key.to_bytes();
        assert!(StoreKey::from_bytes(&wire[..STORE_KEY_LEN - 1]).is_err());
        assert!(StoreKey::from_bytes(&[wire.as_slice(), &[0]].concat()).is_err());
        let mut other_version = wire.to_vec();
        other_version[0] = 99;
        assert!(StoreKey::from_bytes(&other_version).is_err());
        assert!(StoreKey::from_bytes(&[]).is_err());
    }

    #[test]
    fn a_key_for_another_store_is_refused() {
        let (_, key) = keyed("correct horse");
        // Same passphrase, new salt: a different key.
        let other = sealed("correct horse");
        assert!(matches!(
            SecretStore::decrypt_with_key_limits(&other, &key, TEST_LIMITS),
            Err(SecretsError::WrongPassphrase)
        ));
    }

    #[test]
    fn a_key_whose_bytes_were_altered_is_refused() {
        let (bytes, key) = keyed("correct horse");
        let mut wire = key.to_bytes().to_vec();
        let last = wire.len() - 1;
        wire[last] ^= 1;
        let bad = StoreKey::from_bytes(&wire).unwrap();
        assert!(matches!(
            SecretStore::decrypt_with_key_limits(&bytes, &bad, TEST_LIMITS),
            Err(SecretsError::WrongPassphrase)
        ));
    }

    #[test]
    fn a_hostile_header_is_checked_before_using_a_key() {
        let (mut bytes, key) = keyed("correct horse");
        bytes[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            SecretStore::decrypt_with_key_limits(&bytes, &key, TEST_LIMITS),
            Err(SecretsError::KdfTooExpensive { .. })
        ));
    }

    #[test]
    fn sealing_with_a_key_keeps_the_passphrase_working() {
        let (bytes, key) = keyed("correct horse");
        let mut store = sample();
        store.insert("kuma", secret("k-123")).unwrap();
        let (resealed, again) = store.seal(&Seal::Key(key.clone())).unwrap();
        // Fresh nonce, same salt and parameters.
        assert_ne!(
            resealed[30 + SALT_LEN..HEADER_LEN],
            bytes[30 + SALT_LEN..HEADER_LEN]
        );
        assert_eq!(resealed[..30 + SALT_LEN], bytes[..30 + SALT_LEN]);
        let s = open(&resealed, "correct horse").unwrap();
        assert_eq!(s.get("kuma").unwrap().expose_secret(), "k-123");
        assert_eq!(again.to_bytes(), key.to_bytes());
    }

    #[test]
    fn sealing_with_a_passphrase_returns_its_key() {
        let (bytes, key) = sample()
            .seal_with(&Seal::Passphrase(secret("correct horse")), TEST_PARAMS)
            .unwrap();
        assert!(SecretStore::decrypt_with_key_limits(&bytes, &key, TEST_LIMITS).is_ok());
        assert!(open(&bytes, "correct horse").is_ok());
    }

    #[test]
    fn a_store_key_never_shows_its_bytes() {
        let (_, key) = keyed("correct horse");
        let shown = format!("{key:?} {:?}", Seal::Key(key.clone()));
        assert!(!shown.contains(&format!("{:?}", &key.key[..4])), "{shown}");
        assert!(shown.contains("StoreKey"), "{shown}");
    }

    #[test]
    fn new_passphrase_needs_8_chars() {
        assert!(matches!(
            check_new_passphrase(&secret("1234567")),
            Err(SecretsError::PassphraseTooShort { min: 8 })
        ));
        assert!(check_new_passphrase(&secret("12345678")).is_ok());
        // Counted in characters, not bytes: 8 characters, 10 bytes.
        assert!(check_new_passphrase(&secret("pässwörd")).is_ok());
        assert!(check_new_passphrase(&secret("pässwör")).is_err());
    }

    #[test]
    fn decrypt_does_not_apply_the_rule() {
        // Stores made before the rule (short PINs) must still open.
        assert!(open(&sealed("1234"), "1234").is_ok());
    }

    #[test]
    fn round_trip_preserves_entries_including_equals_in_values() {
        let back = open(&sealed("correct horse"), "correct horse").unwrap();
        assert_eq!(back.names().collect::<Vec<_>>(), ["extra", "pve"]);
        assert_eq!(back.get("extra").unwrap().expose_secret(), "AbC=def");
    }

    #[test]
    fn each_encryption_uses_a_fresh_salt_and_nonce() {
        let (a, b) = (sealed("pw"), sealed("pw"));
        assert_ne!(a[30..HEADER_LEN], b[30..HEADER_LEN]);
        assert_ne!(a[HEADER_LEN..], b[HEADER_LEN..]);
    }

    #[test]
    fn ciphertext_does_not_contain_values_or_names() {
        let hay = String::from_utf8_lossy(&sealed("pw")).into_owned();
        assert!(!hay.contains("8f1c-token") && !hay.contains("pve"));
    }

    #[test]
    fn wrong_passphrase_is_reported_as_such() {
        let err = open(&sealed("right"), "wrong").unwrap_err();
        assert!(matches!(err, SecretsError::WrongPassphrase), "got {err}");
    }

    #[test]
    fn flipping_any_byte_is_detected_and_never_panics() {
        let good = sealed("pw");
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            assert!(open(&bad, "pw").is_err(), "byte {i} tamper went undetected");
        }
    }

    #[test]
    fn truncated_or_oversized_files_are_corrupt() {
        let good = sealed("pw");
        for len in [0, 10, HEADER_LEN, HEADER_LEN + TAG_LEN - 1] {
            assert!(
                matches!(open(&good[..len], "pw"), Err(SecretsError::Corrupt(_))),
                "len {len}"
            );
        }
        let huge = vec![0u8; MAX_FILE_LEN + 1];
        assert!(matches!(open(&huge, "pw"), Err(SecretsError::Corrupt(_))));
    }

    #[test]
    fn costly_parameters_are_refused_before_deriving_a_key() {
        // A hostile header asking for 4 GiB must fail fast, not allocate.
        let mut bad = sealed("pw");
        bad[18..22].copy_from_slice(&(4 * 1024 * 1024u32).to_le_bytes());
        let started = std::time::Instant::now();
        let err = open(&bad, "pw").unwrap_err();
        assert!(
            matches!(err, SecretsError::KdfTooExpensive { .. }),
            "got {err}"
        );
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }

    #[test]
    fn weak_parameters_are_refused_on_the_device() {
        let err = SecretStore::decrypt(&sealed("pw"), &secret("pw")).unwrap_err();
        assert!(matches!(err, SecretsError::KdfTooWeak), "got {err}");
    }

    #[test]
    fn production_parameters_round_trip_on_the_device_path() {
        let pass = secret("1234");
        let bytes = sample().encrypt(&pass).unwrap();
        let back = SecretStore::decrypt(&bytes, &pass).unwrap();
        assert_eq!(back.names().count(), 2);
    }

    #[test]
    fn other_files_are_corrupt() {
        assert!(matches!(
            open(b"not a store, just some bytes in a file....", "pw"),
            Err(SecretsError::Corrupt(_))
        ));
        let mut wrong_version = sealed("pw");
        wrong_version[16] = 1;
        assert!(matches!(
            open(&wrong_version, "pw"),
            Err(SecretsError::Corrupt(_))
        ));
    }

    #[test]
    fn names_and_values_are_validated() {
        let mut s = SecretStore::new();
        assert!(matches!(
            s.insert("Bad Name", secret("x")),
            Err(SecretsError::InvalidName(_))
        ));
        assert!(matches!(
            s.insert("ok", secret("two\nlines")),
            Err(SecretsError::InvalidValue(_))
        ));
    }

    #[test]
    fn debug_shows_names_never_values() {
        let dbg = format!("{:?}", sample());
        assert!(dbg.contains("pve") && !dbg.contains("8f1c-token"), "{dbg}");
    }

    mod fuzz {
        //! Property-based fuzz tests (SECURITY.md threat T6): whatever the
        //! bytes, decryption returns an error or a store, never panics, and
        //! never accepts a modified file.
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

            #[test]
            fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
                let _ = open(&bytes, "pw");
            }

            #[test]
            fn valid_header_random_body_never_panics(body in prop::collection::vec(any::<u8>(), 0..256)) {
                let mut bytes = sealed("pw")[..HEADER_LEN].to_vec();
                bytes.extend_from_slice(&body);
                prop_assert!(open(&bytes, "pw").is_err());
            }

            #[test]
            fn any_mutation_of_a_real_store_is_rejected(
                edits in prop::collection::vec((any::<prop::sample::Index>(), 1u8..=255), 1..6),
            ) {
                let good = sealed("pw");
                let mut bad = good.clone();
                for (at, xor) in edits {
                    let i = at.index(bad.len());
                    bad[i] ^= xor;
                }
                prop_assume!(bad != good);
                prop_assert!(open(&bad, "pw").is_err());
            }

            #[test]
            fn arbitrary_kdf_params_fail_fast_or_cleanly(m in any::<u32>(), t in any::<u32>(), p in any::<u32>()) {
                let mut bytes = sealed("pw");
                bytes[18..22].copy_from_slice(&m.to_le_bytes());
                bytes[22..26].copy_from_slice(&t.to_le_bytes());
                bytes[26..30].copy_from_slice(&p.to_le_bytes());
                // Device limits: anything outside them is refused before any
                // key derivation, so this stays fast for every input.
                let started = std::time::Instant::now();
                let result = SecretStore::decrypt(&bytes, &secret("pw"));
                prop_assert!(result.is_err());
                let within = (DEVICE_LIMITS.min.m_cost_kib..=DEVICE_LIMITS.max.m_cost_kib).contains(&m)
                    && (DEVICE_LIMITS.min.t_cost..=DEVICE_LIMITS.max.t_cost).contains(&t)
                    && p == 1;
                if !within {
                    prop_assert!(started.elapsed() < std::time::Duration::from_millis(50));
                }
            }

            #[test]
            fn arbitrary_names_and_values_round_trip_or_are_rejected(
                name in "\\PC{0,80}",
                value in "\\PC{0,200}",
            ) {
                let mut s = SecretStore::new();
                if s.insert(&name, secret(&value)).is_ok() {
                    let bytes = s.encrypt_with(&secret("pw"), TEST_PARAMS).unwrap();
                    let back = open(&bytes, "pw").unwrap();
                    prop_assert_eq!(back.get(&name).unwrap().expose_secret(), value.as_str());
                }
            }
        }
    }

    #[test]
    fn missing_lists_config_secrets_absent_from_the_store() {
        let cfg =
            Config::from_yaml(include_str!("../../../examples/config/full-stack.yaml")).unwrap();
        assert_eq!(sample().missing(&cfg), ["grafana", "kuma"]);
    }
}
