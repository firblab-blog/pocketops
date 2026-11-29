//! Writing the config and the secret store safely.
//!
//! - One writer at a time: [`lock`] takes an advisory lock on `.setup.lock`
//!   in the config directory (the running app takes none; it never writes).
//! - Nothing is written unless the pair is valid: the config re-parses and
//!   validates, and the store holds every secret it refers to.
//! - The previous config is kept as `config.yaml.bak`. The previous store
//!   is kept as `secrets.store.bak` only while saving, and removed once both
//!   files are in place (it holds the old passphrase's store and any
//!   removed tokens). A config with no secrets (`unlock: none`) removes the
//!   old store as well.
//! - Each file is written to a temporary file (`0600`), synced and renamed.
//!   The store goes first, so the config never refers to a secret the store
//!   lacks; a failure in between is reported as
//!   [`SetupError::Mismatched`].
//! - The directory is `0700`.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use super::SetupError;
use crate::config::{Config, ConfigError};
use crate::secrets::{Seal, SecretStore, StoreKey};

/// Name of the lock file in the config directory.
pub const LOCK_FILE: &str = ".setup.lock";
/// First line of a config written by automation (the `FirbLab` Ansible role).
const MANAGED_HEADER: &str = "# Managed by Ansible";

/// Where the config and the store live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDir {
    /// The directory holding both files (and the lock and backups).
    pub dir: PathBuf,
    /// `config.yaml`.
    pub config: PathBuf,
    /// `secrets.store`.
    pub store: PathBuf,
}

impl ConfigDir {
    /// From the two file paths; the directory is the config's parent.
    #[must_use]
    pub fn from_paths(config: &Path, store: &Path) -> Self {
        Self {
            dir: parent_dir(config).to_path_buf(),
            config: config.to_path_buf(),
            store: store.to_path_buf(),
        }
    }
}

/// Held while setup may write; released when dropped.
#[derive(Debug)]
pub struct WriteLock {
    _file: File,
    #[cfg(not(unix))]
    path: PathBuf,
}

#[cfg(not(unix))]
impl Drop for WriteLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The directory a file lives in; `.` for a bare file name (whose
/// `parent()` is the empty path, which can't be opened).
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn io(what: &str, path: &Path, e: &std::io::Error) -> SetupError {
    SetupError::Io(format!("cannot {what} {}: {e}", path.display()))
}

/// Create the config directory if needed and make it owner-only.
fn ensure_dir(dir: &Path) -> Result<(), SetupError> {
    std::fs::create_dir_all(dir).map_err(|e| io("create", dir, &e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| io("set permissions on", dir, &e))?;
    }
    Ok(())
}

/// Take the setup lock.
///
/// # Errors
/// [`SetupError::Busy`] if another setup holds it, [`SetupError::Io`] if
/// the directory or the lock file can't be created.
pub fn lock(d: &ConfigDir) -> Result<WriteLock, SetupError> {
    ensure_dir(&d.dir)?;
    let path = d.dir.join(LOCK_FILE);
    #[cfg(unix)]
    {
        use rustix::fs::{FlockOperation, flock};
        let file = owner_only_options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| io("open", &path, &e))?;
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(WriteLock { _file: file }),
            Err(rustix::io::Errno::WOULDBLOCK) => Err(SetupError::Busy),
            Err(e) => Err(io("lock", &path, &e.into())),
        }
    }
    #[cfg(not(unix))]
    {
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => Ok(WriteLock { _file: file, path }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(SetupError::Busy),
            Err(e) => Err(io("create", &path, &e)),
        }
    }
}

fn owner_only_options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts
}

/// Write `bytes` to `path` atomically: a `0600` temporary file next to it,
/// synced, then renamed over it, then the directory synced.
///
/// # Errors
/// An I/O error with the path in its message.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), SetupError> {
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);
    let mut f = owner_only_options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| io("write", &tmp, &e))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| io("write", &tmp, &e))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| io("replace", path, &e))?;
    #[cfg(unix)]
    {
        let dir = parent_dir(path);
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| io("sync", dir, &e))?;
    }
    Ok(())
}

/// Copy `path` to `path.bak` (owner-only) if it exists.
fn backup(path: &Path) -> Result<(), SetupError> {
    if !path.exists() {
        return Ok(());
    }
    let bytes = std::fs::read(path).map_err(|e| io("read", path, &e))?;
    write_atomic(&bak_of(path), &bytes)
}

fn bak_of(path: &Path) -> PathBuf {
    let mut bak = path.as_os_str().to_owned();
    bak.push(".bak");
    PathBuf::from(bak)
}

/// Save the config and, when it refers to secrets, the store sealed with
/// `seal` (a passphrase, or a key handed over from an unlock); returns the
/// key that opens the saved store. With `seal == None` (`unlock: none`, no
/// secrets), any old store and its backup are removed once the config is
/// saved: nothing refers to them, and kept they would be old tokens to
/// guess offline.
///
/// # Errors
/// [`SetupError::Invalid`] or [`SetupError::Missing`] before anything is
/// written; [`SetupError::Io`]/[`SetupError::Secrets`] while writing;
/// [`SetupError::Mismatched`] if the store was saved but the config wasn't.
pub fn save(
    lock: &WriteLock,
    d: &ConfigDir,
    cfg: &Config,
    store: &SecretStore,
    seal: Option<&Seal>,
) -> Result<Option<StoreKey>, SetupError> {
    save_inner(lock, d, cfg, store, seal, || Ok(()))
}

/// [`save`], with a step that runs between the two renames (tests use it to
/// simulate a crash there).
fn save_inner(
    _lock: &WriteLock,
    d: &ConfigDir,
    cfg: &Config,
    store: &SecretStore,
    seal: Option<&Seal>,
    between: impl FnOnce() -> std::io::Result<()>,
) -> Result<Option<StoreKey>, SetupError> {
    // Validate exactly what will be written.
    let yaml = cfg
        .to_yaml()
        .map_err(|e| SetupError::Invalid(vec![e.to_string()]))?;
    let checked = Config::from_yaml(&yaml).map_err(|e| match e {
        ConfigError::Invalid(problems) => SetupError::Invalid(problems),
        other => SetupError::Invalid(vec![other.to_string()]),
    })?;
    let sealed = if let Some(seal) = seal {
        let missing: Vec<String> = store
            .missing(&checked)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if !missing.is_empty() {
            return Err(SetupError::Missing(missing));
        }
        Some(store.seal(seal)?)
    } else {
        let names: Vec<String> = checked.secret_names().map(str::to_owned).collect();
        if !names.is_empty() {
            return Err(SetupError::Missing(names));
        }
        None
    };

    ensure_dir(&d.dir)?;
    backup(&d.config)?;
    if let Some((bytes, _)) = &sealed {
        backup(&d.store)?;
        write_atomic(&d.store, bytes)?;
    }
    between().map_err(|_| SetupError::Mismatched {
        bak: bak_of(&d.config),
    })?;
    write_atomic(&d.config, yaml.as_bytes()).map_err(|_| SetupError::Mismatched {
        bak: bak_of(&d.config),
    })?;
    // The pair is saved. The previous store is only needed until here: kept
    // longer, it would be one more copy of the old passphrase's store (and
    // of any removed tokens) to guess offline. With no secrets the config
    // refers to no store at all, so the old one goes too (the config is
    // already written, so a failure here leaves a loadable setup).
    if sealed.is_none() {
        remove_if_present(&d.store)?;
    }
    remove_if_present(&bak_of(&d.store))?;
    Ok(sealed.map(|(_, key)| key))
}

/// Remove `path`; a missing file is fine.
fn remove_if_present(path: &Path) -> Result<(), SetupError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io("remove", path, &e)),
    }
}

/// Whether a config was written by automation (its first line is the
/// `FirbLab` role's header), so wizard edits would be overwritten.
#[must_use]
pub fn is_managed(yaml: &str) -> bool {
    yaml.lines()
        .next()
        .is_some_and(|l| l.starts_with(MANAGED_HEADER))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    const PVE: &str = "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://pve.example.lan:8006\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\nscreens: [home, proxmox]\n";
    const PVE_KUMA: &str = "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://pve.example.lan:8006\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\n  kuma:\n    type: uptime_kuma\n    url: https://kuma.example.lan\n    api_key: { secret: kuma }\nscreens: [home, proxmox, alerts]\n";

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    fn phrase(s: &str) -> Seal {
        Seal::Passphrase(secret(s))
    }

    #[test]
    fn crash_after_store_rename_leaves_a_loadable_or_repairable_pair() {
        let root = std::env::temp_dir().join(format!("pocketops-crash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let d = ConfigDir::from_paths(&root.join("config.yaml"), &root.join("secrets.store"));
        let lock = lock(&d).unwrap();

        let old = Config::from_yaml(PVE).unwrap();
        let mut old_store = SecretStore::new();
        old_store.insert("pve", secret("pve-token")).unwrap();
        save(&lock, &d, &old, &old_store, Some(&phrase("old-passphrase"))).unwrap();

        // Add Kuma and change the passphrase; "crash" before the config rename.
        let new = Config::from_yaml(PVE_KUMA).unwrap();
        let mut new_store = old_store;
        new_store.insert("kuma", secret("kuma-key")).unwrap();
        let err = save_inner(
            &lock,
            &d,
            &new,
            &new_store,
            Some(&phrase("new-passphrase")),
            || Err(std::io::Error::other("power loss")),
        );
        assert!(matches!(err, Err(SetupError::Mismatched { .. })), "{err:?}");
        let msg = err.unwrap_err().to_string();
        assert!(msg.contains("save again"), "{msg}");

        // On disk: the old config and the new store. It opens with the new
        // passphrase and has every secret the old config needs, so the app
        // starts; nothing is missing to repair.
        let on_disk = Config::from_path(&d.config).unwrap();
        assert_eq!(on_disk, old);
        let opened =
            SecretStore::decrypt(&std::fs::read(&d.store).unwrap(), &secret("new-passphrase"))
                .unwrap();
        assert_eq!(opened.missing(&on_disk), Vec::<&str>::new());
        // And the new config, once saved, would find its new secret there.
        assert_eq!(opened.missing(&new), Vec::<&str>::new());
        let _ = std::fs::remove_dir_all(&root);
    }
}
