//! Handing the store key between the app and setup, so the PIN is typed once
//! (U5, `docs/superpowers/specs/2026-11-22-one-pin-design.md`).
//!
//! The app and setup run as two sandboxed user units (`packaging/launch`);
//! both inherit the user manager's session keyring. The app puts the key
//! that opened the store there when it exits to setup; setup takes it, and
//! puts the saved store's key there for the app when it is done.
//!
//! What moves is a [`StoreKey`] (the Argon2id output with its salt and
//! parameters), never the PIN or passphrase. The key is possessor-only
//! (processes that share this session keyring: the user manager's
//! children, not an SSH login), expires after [`TIMEOUT_SECS`] even if
//! nobody takes it, is invalidated as soon as it is read, and never reaches
//! disk. Every failure is silent and falls back to asking for the PIN.

use pocketops_core::secrets::StoreKey;

/// The key's description in the session keyring.
pub const DESCRIPTION: &str = "pocketops:store-key";
/// Seconds a key waits to be taken before the kernel drops it.
pub const TIMEOUT_SECS: usize = 60;
// The design promises at most a minute.
const _: () = assert!(TIMEOUT_SECS <= 60);

/// Where a store key waits between the app and setup.
pub trait Handoff {
    /// Take the waiting key, if any (it is gone afterwards).
    fn take(&self) -> Option<StoreKey>;
    /// Leave `key` for the next process. Failures are ignored: the next
    /// process then asks for the PIN.
    fn give(&self, key: &StoreKey);
}

/// No hand-over: setup over SSH (another session) and tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHandoff;

impl Handoff for NoHandoff {
    fn take(&self) -> Option<StoreKey> {
        None
    }
    fn give(&self, _key: &StoreKey) {}
}

/// The kernel session keyring (Linux); does nothing elsewhere.
#[derive(Debug, Clone, Copy, Default)]
pub struct SessionKeyring;

#[cfg(target_os = "linux")]
impl Handoff for SessionKeyring {
    fn take(&self) -> Option<StoreKey> {
        use linux_keyutils::{KeyRing, KeyRingIdentifier};
        use pocketops_core::secrets::STORE_KEY_LEN;
        use zeroize::Zeroizing;

        let ring = KeyRing::from_special_id(KeyRingIdentifier::Session, false).ok()?;
        let key = ring.search(DESCRIPTION).ok()?;
        // One byte more than a store key, to notice a longer payload.
        let mut buf = Zeroizing::new([0u8; STORE_KEY_LEN + 1]);
        let read = key.read(&mut *buf);
        // Gone whatever was read: a key is used once.
        let _ = key.invalidate();
        match read {
            Ok(n) if n == STORE_KEY_LEN => StoreKey::from_bytes(&buf[..n]).ok(),
            _ => None,
        }
    }

    fn give(&self, store_key: &StoreKey) {
        use linux_keyutils::{KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, Permission};

        let Ok(ring) = KeyRing::from_special_id(KeyRingIdentifier::Session, false) else {
            return;
        };
        let bytes = store_key.to_bytes();
        let Ok(key) = ring.add_key(DESCRIPTION, bytes.as_slice()) else {
            return;
        };
        // Possessors only: the kernel's default also lets the owning user
        // view it from any session.
        let perms = KeyPermissionsBuilder::builder()
            .posessor(Permission::ALL)
            .user(Permission::empty())
            .group(Permission::empty())
            .world(Permission::empty())
            .build();
        if key.set_timeout(TIMEOUT_SECS).is_err() || key.set_perms(perms).is_err() {
            let _ = key.invalidate();
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl Handoff for SessionKeyring {
    fn take(&self) -> Option<StoreKey> {
        None
    }
    fn give(&self, _key: &StoreKey) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_handoff_holds_nothing() {
        assert!(NoHandoff.take().is_none());
    }

    #[test]
    fn the_description_is_specific_to_pocketops() {
        assert!(DESCRIPTION.starts_with("pocketops:"));
    }
}
