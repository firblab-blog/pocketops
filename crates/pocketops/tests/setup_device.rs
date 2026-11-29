//! `pocketops --setup`: the wizard on the device's screen, driven by a
//! scripted keyboard that types one key each time the screen is idle.
//! Connection tests go to 127.0.0.1:1, which refuses at once.
#![cfg(unix)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc;

use std::cell::RefCell;

use pocketops::handoff::{Handoff, NoHandoff};
use pocketops::setup_cli::Outcome;
use pocketops::setup_device::{SetupMsg, setup_loop};
use pocketops::shell::{Paths, setup_start};
use pocketops_core::config::Config;
use pocketops_core::console::keys::Key;
use pocketops_core::secrets::{Seal, SecretStore, StoreKey};
use pocketops_core::setup::persist::{self, ConfigDir};
use secrecy::{ExposeSecret, SecretString};

const PASS: &str = "correct horse";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("pocketops-dev-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn paths(&self) -> Paths {
        Paths {
            config: self.0.join("pocketops/config.yaml"),
            store: self.0.join("pocketops/secrets.store"),
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(s: &str) -> Vec<Key> {
    s.chars().map(Key::Char).collect()
}

/// Run the loop, typing `keys` one per idle frame. Returns the outcome and
/// how many frames were drawn.
fn drive(p: &Paths, keys: Vec<Key>) -> (Result<Outcome, String>, usize) {
    drive_with(p, keys, &NoHandoff)
}

/// [`drive`] with a hand-over in place of the kernel keyring.
fn drive_with(
    p: &Paths,
    keys: Vec<Key>,
    handoff: &dyn Handoff,
) -> (Result<Outcome, String>, usize) {
    let (tx, rx) = mpsc::channel();
    let mut keys: VecDeque<Key> = keys.into();
    let mut frames = 0;
    let feed = tx.clone();
    let out = setup_loop(p, setup_start(p), handoff, &tx, &rx, |_, busy| {
        frames += 1;
        if !busy {
            // Out of keys: leave, so a test that stalls fails instead of
            // hanging.
            let k = keys.pop_front().unwrap_or(Key::Ctrl('q'));
            feed.send(SetupMsg::Key(k)).unwrap();
            if keys.is_empty() {
                keys.push_back(Key::Char('y'));
            }
        }
        Ok(())
    });
    (out, frames)
}

#[test]
fn fresh_setup_on_the_device_saves_a_valid_pair() {
    let t = Dir::new("fresh");
    let p = t.paths();
    let mut keys = vec![
        Key::Enter,     // welcome: yes
        Key::Char(' '), // pick Proxmox
        Key::Enter,
        Key::Enter, // name: pve (prefilled)
    ];
    keys.extend(text("https://127.0.0.1:1"));
    keys.push(Key::Enter);
    keys.extend(text("pocketops@pve!ro"));
    keys.push(Key::Enter);
    keys.extend(text("tok-123"));
    keys.push(Key::Tab); // reveal the last 4: changes nothing typed
    keys.push(Key::Enter);
    // Test failed (refused): continue without a working test.
    keys.extend([Key::Down, Key::Down, Key::Enter]);
    keys.extend(text(PASS));
    keys.push(Key::Enter);
    keys.extend(text(PASS));
    keys.push(Key::Enter);
    keys.push(Key::Enter); // review: save
    keys.push(Key::Enter); // saved: start
    let (out, _) = drive(&p, keys);
    assert_eq!(out, Ok(Outcome::Saved));
    let cfg = Config::from_path(&p.config).unwrap();
    assert!(cfg.sources.contains_key("pve"));
    let store = SecretStore::decrypt(
        &std::fs::read(&p.store).unwrap(),
        &SecretString::from(PASS.to_owned()),
    )
    .unwrap();
    assert_eq!(store.get("pve").unwrap().expose_secret(), "tok-123");
}

/// A keyring stand-in: holds one key to take, records what is given.
#[derive(Default)]
struct FakeKeyring {
    held: RefCell<Option<StoreKey>>,
    given: RefCell<Vec<StoreKey>>,
}

impl Handoff for FakeKeyring {
    fn take(&self) -> Option<StoreKey> {
        self.held.borrow_mut().take()
    }
    fn give(&self, key: &StoreKey) {
        self.given.borrow_mut().push(key.clone());
    }
}

const PVE_KUMA: &str = "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://127.0.0.1:1\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\n  kuma:\n    type: uptime_kuma\n    url: https://127.0.0.1:1\n    api_key: { secret: kuma }\n";

/// A config naming `pve` and `kuma` with a store that has only `pve`
/// (the repair case); returns the key the app would have handed over.
fn store_missing_kuma(p: &Paths) -> StoreKey {
    std::fs::create_dir_all(p.config.parent().unwrap()).unwrap();
    std::fs::write(&p.config, PVE_KUMA).unwrap();
    let mut store = SecretStore::new();
    store
        .insert("pve", SecretString::from("pve-token".to_owned()))
        .unwrap();
    let (bytes, key) = store
        .seal(&Seal::Passphrase(SecretString::from(PASS.to_owned())))
        .unwrap();
    std::fs::write(&p.store, bytes).unwrap();
    key
}

#[test]
fn a_handed_over_key_repairs_without_the_passphrase_and_is_handed_back() {
    let t = Dir::new("handoff");
    let p = t.paths();
    let key = store_missing_kuma(&p);
    let ring = FakeKeyring::default();
    *ring.held.borrow_mut() = Some(key);
    // No passphrase in the keys: the repair asks for kuma's token at once.
    let mut keys = text("kuma-key");
    keys.push(Key::Enter);
    keys.push(Key::Enter); // review: save
    keys.push(Key::Enter); // saved: start
    let (out, _) = drive_with(&p, keys, &ring);
    assert_eq!(out, Ok(Outcome::Saved));
    let bytes = std::fs::read(&p.store).unwrap();
    let store = SecretStore::decrypt(&bytes, &SecretString::from(PASS.to_owned())).unwrap();
    assert_eq!(store.get("kuma").unwrap().expose_secret(), "kuma-key");
    let given = ring.given.borrow();
    assert_eq!(given.len(), 1, "the saved store's key goes back to the app");
    assert!(SecretStore::decrypt_with_key(&bytes, &given[0]).is_ok());
}

#[test]
fn a_key_for_another_store_falls_back_to_the_passphrase() {
    let t = Dir::new("handoff-stale");
    let p = t.paths();
    store_missing_kuma(&p);
    let stale = store_missing_kuma(&Dir::new("handoff-other").paths());
    let ring = FakeKeyring::default();
    *ring.held.borrow_mut() = Some(stale);
    let mut keys = text(PASS);
    keys.push(Key::Enter);
    keys.extend(text("kuma-key"));
    keys.push(Key::Enter);
    keys.push(Key::Enter);
    keys.push(Key::Enter);
    let (out, _) = drive_with(&p, keys, &ring);
    assert_eq!(out, Ok(Outcome::Saved));
}

#[test]
fn leaving_without_saving_hands_nothing_back() {
    let t = Dir::new("handoff-quit");
    let p = t.paths();
    let key = store_missing_kuma(&p);
    let ring = FakeKeyring::default();
    *ring.held.borrow_mut() = Some(key);
    let (out, _) = drive_with(&p, vec![Key::Ctrl('q'), Key::Char('y')], &ring);
    assert_eq!(out, Ok(Outcome::Quit));
    assert!(ring.given.borrow().is_empty());
}

#[test]
fn ctrl_q_asks_then_leaves_without_writing() {
    let t = Dir::new("quit");
    let p = t.paths();
    let (out, _) = drive(&p, vec![Key::Ctrl('q'), Key::Char('y')]);
    assert_eq!(out, Ok(Outcome::Quit));
    assert!(!p.config.exists() && !p.store.exists());
}

#[test]
fn a_second_setup_is_refused() {
    let t = Dir::new("busy");
    let p = t.paths();
    let _held = persist::lock(&ConfigDir::from_paths(&p.config, &p.store)).unwrap();
    // The reason is shown until a key is pressed.
    let (out, frames) = drive(&p, vec![Key::Enter]);
    assert!(out.unwrap_err().contains("already open"));
    assert_eq!(
        frames, 2,
        "the reason, then a blank screen for the launcher"
    );
}

#[test]
fn a_wrong_passphrase_is_reported_and_retried() {
    let t = Dir::new("wrong");
    let p = t.paths();
    let d = ConfigDir::from_paths(&p.config, &p.store);
    {
        let lock = persist::lock(&d).unwrap();
        let mut store = SecretStore::new();
        store
            .insert("pve", SecretString::from("pve-token".to_owned()))
            .unwrap();
        persist::save(
            &lock,
            &d,
            &Config::from_yaml("unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://127.0.0.1:1\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\nscreens: [home, proxmox]\n").unwrap(),
            &store,
            Some(&Seal::Passphrase(SecretString::from(PASS.to_owned()))),
        )
        .unwrap();
    }
    let before = std::fs::read(&p.config).unwrap();
    let mut keys = text("not it");
    keys.push(Key::Enter);
    // Could not unlock: try again (default), then the right one; menu:
    // quit without saving (7th), confirm.
    keys.push(Key::Enter);
    keys.extend(text(PASS));
    keys.push(Key::Enter);
    keys.extend([Key::Down; 6]);
    keys.extend([Key::Enter, Key::Char('y')]);
    let (out, _) = drive(&p, keys);
    assert_eq!(out, Ok(Outcome::Quit));
    assert_eq!(std::fs::read(&p.config).unwrap(), before);
}
