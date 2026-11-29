//! Saving what the setup wizard built: owner-only files, `.bak` copies, one
//! writer at a time, and nothing written unless the pair is valid.

use std::path::PathBuf;

use pocketops_core::config::Config;
use pocketops_core::secrets::{Seal, SecretStore};
use pocketops_core::setup::SetupError;
use pocketops_core::setup::persist::{self, ConfigDir};
use secrecy::SecretString;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p =
            std::env::temp_dir().join(format!("pocketops-persist-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    /// A config dir one level down that does not exist yet.
    fn config_dir(&self) -> ConfigDir {
        let d = self.0.join("pocketops");
        ConfigDir::from_paths(&d.join("config.yaml"), &d.join("secrets.store"))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PVE: &str = "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://pve.example.lan:8006\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\nscreens: [home, proxmox]\n";
const NONE: &str = "unlock: none\nsources: {}\nscreens: [home, portcheck]\n";

fn secret(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

fn phrase(s: &str) -> Seal {
    Seal::Passphrase(secret(s))
}

fn store_with(names: &[&str]) -> SecretStore {
    let mut s = SecretStore::new();
    for n in names {
        s.insert(n, secret("token-value")).unwrap();
    }
    s
}

#[cfg(unix)]
fn mode(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
#[cfg(unix)]
fn save_writes_owner_only_files_and_dir() {
    let t = Dir::new("modes");
    let d = t.config_dir();
    let lock = persist::lock(&d).unwrap();
    let cfg = Config::from_yaml(PVE).unwrap();
    persist::save(
        &lock,
        &d,
        &cfg,
        &store_with(&["pve"]),
        Some(&phrase("passphrase1")),
    )
    .unwrap();
    assert_eq!(mode(&d.dir), 0o700);
    assert_eq!(mode(&d.config), 0o600);
    assert_eq!(mode(&d.store), 0o600);
    assert_eq!(Config::from_path(&d.config).unwrap(), cfg);
    let bytes = std::fs::read(&d.store).unwrap();
    let opened = SecretStore::decrypt(&bytes, &secret("passphrase1")).unwrap();
    assert_eq!(opened.missing(&cfg), Vec::<&str>::new());
}

#[test]
fn a_save_sealed_with_the_handed_over_key_still_opens_with_the_passphrase() {
    let t = Dir::new("keyed");
    let d = t.config_dir();
    let lock = persist::lock(&d).unwrap();
    let cfg = Config::from_yaml(PVE).unwrap();
    let key = persist::save(
        &lock,
        &d,
        &cfg,
        &store_with(&["pve"]),
        Some(&phrase("passphrase1")),
    )
    .unwrap()
    .expect("a store was written, so its key comes back");
    let bytes = std::fs::read(&d.store).unwrap();
    let (_, opened_with) = SecretStore::decrypt_keyed(&bytes, &secret("passphrase1")).unwrap();
    assert_eq!(opened_with.to_bytes(), key.to_bytes());

    // Setup re-saves with that key (no passphrase typed): same PIN opens it.
    let again = persist::save(
        &lock,
        &d,
        &cfg,
        &store_with(&["pve"]),
        Some(&Seal::Key(key)),
    )
    .unwrap()
    .unwrap();
    let bytes = std::fs::read(&d.store).unwrap();
    assert!(SecretStore::decrypt(&bytes, &secret("passphrase1")).is_ok());
    assert!(SecretStore::decrypt_with_key(&bytes, &again).is_ok());
}

#[test]
fn a_save_without_secrets_returns_no_key() {
    let t = Dir::new("nokey");
    let d = t.config_dir();
    let lock = persist::lock(&d).unwrap();
    let cfg = Config::from_yaml(NONE).unwrap();
    assert!(
        persist::save(&lock, &d, &cfg, &SecretStore::new(), None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn save_keeps_a_config_bak_but_no_old_store() {
    let t = Dir::new("bak");
    let d = t.config_dir();
    let lock = persist::lock(&d).unwrap();
    let cfg = Config::from_yaml(PVE).unwrap();
    persist::save(
        &lock,
        &d,
        &cfg,
        &store_with(&["pve"]),
        Some(&phrase("passphrase1")),
    )
    .unwrap();
    let (old_cfg, old_store) = (
        std::fs::read(&d.config).unwrap(),
        std::fs::read(&d.store).unwrap(),
    );
    persist::save(
        &lock,
        &d,
        &cfg,
        &store_with(&["pve"]),
        Some(&phrase("passphrase2")),
    )
    .unwrap();
    assert_eq!(
        std::fs::read(d.dir.join("config.yaml.bak")).unwrap(),
        old_cfg
    );
    // The previous store (old passphrase, maybe removed tokens) is not kept
    // once the save succeeded: it would be one more file to guess offline.
    assert_ne!(std::fs::read(&d.store).unwrap(), old_store);
    assert!(!d.dir.join("secrets.store.bak").exists());
    assert!(!d.dir.join("secrets.store.tmp").exists());
    assert!(!d.dir.join("config.yaml.tmp").exists());
}

#[test]
fn a_relative_config_dir_works() {
    let t = Dir::new("relative");
    let d = ConfigDir::from_paths(
        std::path::Path::new("config.yaml"),
        std::path::Path::new("secrets.store"),
    );
    assert_eq!(d.dir, PathBuf::from("."));
    let prev = std::env::current_dir().unwrap();
    std::env::set_current_dir(&t.0).unwrap();
    let r = persist::lock(&d).and_then(|l| {
        persist::save(
            &l,
            &d,
            &Config::from_yaml(NONE).unwrap(),
            &SecretStore::new(),
            None,
        )
    });
    std::env::set_current_dir(prev).unwrap();
    r.unwrap();
    assert!(t.0.join("config.yaml").exists());
}

#[test]
fn save_refuses_a_config_that_misses_secrets() {
    let t = Dir::new("missing");
    let d = t.config_dir();
    let lock = persist::lock(&d).unwrap();
    let cfg = Config::from_yaml(PVE).unwrap();
    let err = persist::save(
        &lock,
        &d,
        &cfg,
        &SecretStore::new(),
        Some(&phrase("passphrase1")),
    );
    assert!(
        matches!(err, Err(SetupError::Missing(ref m)) if m == &["pve".to_owned()]),
        "{err:?}"
    );
    assert!(!d.config.exists() && !d.store.exists(), "nothing written");
}

#[test]
fn save_refuses_a_config_that_does_not_validate() {
    let t = Dir::new("invalid");
    let d = t.config_dir();
    let lock = persist::lock(&d).unwrap();
    let mut cfg = Config::from_yaml(NONE).unwrap();
    // Not a serial device path: validation refuses it.
    cfg.console = Some(pocketops_core::config::ConsoleConfig {
        device: "/etc/shadow".into(),
        baud: 115_200,
    });
    let err = persist::save(&lock, &d, &cfg, &SecretStore::new(), None);
    assert!(matches!(err, Err(SetupError::Invalid(_))), "{err:?}");
    assert!(!d.config.exists(), "nothing written");
}

#[test]
fn a_second_writer_is_refused() {
    let t = Dir::new("lock");
    let d = t.config_dir();
    let first = persist::lock(&d).unwrap();
    assert!(matches!(persist::lock(&d), Err(SetupError::Busy)));
    drop(first);
    assert!(
        persist::lock(&d).is_ok(),
        "free again once the first writer is done"
    );
}

#[test]
fn unlock_none_removes_the_old_store() {
    // Starting over with no sources must not leave the old tokens behind,
    // encrypted under the old passphrase and open to offline guessing
    // (SECURITY.md: starting over destroys them).
    let t = Dir::new("none");
    let d = t.config_dir();
    let lock = persist::lock(&d).unwrap();
    persist::save(
        &lock,
        &d,
        &Config::from_yaml(PVE).unwrap(),
        &store_with(&["pve"]),
        Some(&phrase("passphrase1")),
    )
    .unwrap();
    assert!(d.store.exists());
    // A leftover backup of the store (from an interrupted save) goes too.
    let mut bak = d.store.clone().into_os_string();
    bak.push(".bak");
    std::fs::write(&bak, b"old store").unwrap();
    persist::save(
        &lock,
        &d,
        &Config::from_yaml(NONE).unwrap(),
        &SecretStore::new(),
        None,
    )
    .unwrap();
    assert_eq!(
        Config::from_path(&d.config).unwrap(),
        Config::from_yaml(NONE).unwrap()
    );
    assert!(!d.store.exists(), "old store removed");
    assert!(
        !std::path::Path::new(&bak).exists(),
        "old store backup removed"
    );
    // Saving again with nothing to remove still works.
    persist::save(
        &lock,
        &d,
        &Config::from_yaml(NONE).unwrap(),
        &SecretStore::new(),
        None,
    )
    .unwrap();
}

#[test]
fn is_managed_matches_the_role_header() {
    assert!(persist::is_managed(
        "# Managed by Ansible (roles/pocketops).\nunlock: none\n"
    ));
    assert!(!persist::is_managed("unlock: none\n# Managed by Ansible\n"));
    assert!(!persist::is_managed(""));
}
