//! `pocketops-secrets`: create and manage the encrypted secret store.
//!
//! Secret values are read from stdin so they can be piped from a password
//! manager or Vault without ever touching disk in plaintext:
//!
//! ```bash
//! pass show homelab/uptime-kuma | pocketops-secrets set secrets.store kuma
//! pocketops-secrets list  secrets.store
//! pocketops-secrets check secrets.store config.yaml
//! pocketops-secrets remove secrets.store kuma
//! ```
//!
//! The PIN/passphrase is prompted on the terminal (twice when creating a
//! store). For automation, `--passphrase-file <path>` reads it from the first
//! line of a file instead; keep that file on tmpfs and delete it afterwards.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pocketops_core::config::Config;
use pocketops_core::secrets::{SecretStore, check_new_passphrase};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

const USAGE: &str = "\
usage: pocketops-secrets [--passphrase-file <path>] <command>

commands:
  set <store> <name>       read the value from stdin and add or replace it
  remove <store> <name>    delete a secret
  list <store>             print secret names (never values)
  check <store> <config>   exit 1 if the config references missing secrets";

/// A user-facing failure: message printed to stderr, exit code 1.
struct Fail(String);

impl<E: std::fmt::Display> From<E> for Fail {
    fn from(e: E) -> Self {
        Self(e.to_string())
    }
}

struct Args {
    passphrase_file: Option<PathBuf>,
    command: Vec<String>,
}

fn parse_args() -> Result<Args, Fail> {
    let mut passphrase_file = None;
    let mut command = Vec::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--passphrase-file" => {
                let p = it
                    .next()
                    .ok_or_else(|| Fail("--passphrase-file needs a path".into()))?;
                passphrase_file = Some(PathBuf::from(p));
            }
            "-h" | "--help" => return Err(Fail(USAGE.into())),
            _ => command.push(a),
        }
    }
    Ok(Args {
        passphrase_file,
        command,
    })
}

fn read_passphrase_file(path: &Path) -> Result<SecretString, Fail> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| Fail(format!("cannot read {}: {e}", path.display())))?,
    );
    let first = text.lines().next().unwrap_or("");
    if first.is_empty() {
        return Err(Fail(format!("{} is empty", path.display())));
    }
    Ok(SecretString::from(first.to_owned()))
}

/// The passphrase for an existing store (one prompt) or a new one (prompt
/// twice and compare).
fn passphrase(args: &Args, creating: bool) -> Result<SecretString, Fail> {
    if let Some(path) = &args.passphrase_file {
        let pass = read_passphrase_file(path)?;
        if creating {
            check_new_passphrase(&pass)?;
        }
        return Ok(pass);
    }
    let first = SecretString::from(rpassword::prompt_password("PIN or passphrase: ")?);
    if first.expose_secret().is_empty() {
        return Err(Fail("empty passphrase".into()));
    }
    if creating {
        check_new_passphrase(&first)?;
        let again = Zeroizing::new(rpassword::prompt_password("Repeat to confirm: ")?);
        if again.as_str() != first.expose_secret() {
            return Err(Fail("passphrases do not match".into()));
        }
    }
    Ok(first)
}

fn load(path: &Path, pass: &SecretString) -> Result<SecretStore, Fail> {
    let bytes =
        std::fs::read(path).map_err(|e| Fail(format!("cannot read {}: {e}", path.display())))?;
    Ok(SecretStore::decrypt(&bytes, pass)?)
}

/// Encrypt and write atomically, owner-only (shared with the setup wizard).
fn save(path: &Path, store: &SecretStore, pass: &SecretString) -> Result<(), Fail> {
    let bytes = store.encrypt(pass)?;
    pocketops_core::setup::persist::write_atomic(path, &bytes)?;
    Ok(())
}

/// One line from stdin, without its line ending. Multi-line values are
/// rejected (the store format is one entry per line).
fn read_value() -> Result<SecretString, Fail> {
    let mut raw = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut raw)?;
    let value = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(&raw);
    if value.is_empty() {
        return Err(Fail("no value on stdin".into()));
    }
    if value.contains(['\n', '\r']) {
        return Err(Fail("value must be a single line".into()));
    }
    Ok(SecretString::from(value.to_owned()))
}

fn run() -> Result<ExitCode, Fail> {
    let args = parse_args()?;
    let cmd: Vec<&str> = args.command.iter().map(String::as_str).collect();
    match cmd.as_slice() {
        ["set", store_path, name] => {
            let path = Path::new(store_path);
            let value = read_value()?;
            let exists = path.exists();
            let pass = passphrase(&args, !exists)?;
            let mut store = if exists {
                load(path, &pass)?
            } else {
                SecretStore::new()
            };
            store.insert(name, value)?;
            save(path, &store, &pass)?;
            eprintln!("stored `{name}` in {}", path.display());
            Ok(ExitCode::SUCCESS)
        }
        ["remove", store_path, name] => {
            let path = Path::new(store_path);
            let pass = passphrase(&args, false)?;
            let mut store = load(path, &pass)?;
            if !store.remove(name) {
                return Err(Fail(format!("no secret named `{name}`")));
            }
            save(path, &store, &pass)?;
            eprintln!("removed `{name}`");
            Ok(ExitCode::SUCCESS)
        }
        ["list", store_path] => {
            let pass = passphrase(&args, false)?;
            for name in load(Path::new(store_path), &pass)?.names() {
                println!("{name}");
            }
            Ok(ExitCode::SUCCESS)
        }
        ["check", store_path, config_path] => {
            let cfg = Config::from_path(Path::new(config_path))?;
            let pass = passphrase(&args, false)?;
            let missing = load(Path::new(store_path), &pass)?.missing(&cfg).join(", ");
            if missing.is_empty() {
                eprintln!("all secrets referenced by the config are present");
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!("missing secrets: {missing}");
                Ok(ExitCode::FAILURE)
            }
        }
        _ => Err(Fail(USAGE.into())),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(Fail(msg)) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}
