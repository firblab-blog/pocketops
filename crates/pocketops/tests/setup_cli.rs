//! `pocketops setup` (the wizard over SSH), driven by a scripted prompter.
//! Connection tests go to 127.0.0.1:1, which refuses at once, so the
//! scripts take "continue without a working test".
#![cfg(unix)]

use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;

use pocketops::setup_cli::{self, Outcome, Prompter};
use pocketops::shell::Paths;
use pocketops_core::config::Config;
use pocketops_core::secrets::{Seal, SecretStore};
use pocketops_core::setup::persist::{self, ConfigDir};
use secrecy::{ExposeSecret, SecretString};

const PASS: &str = "correct horse";

struct Script {
    inputs: VecDeque<&'static str>,
    out: String,
    /// Run when the input `@hook` comes up (then the next input is used).
    hook: Option<Box<dyn FnMut()>>,
}

impl Script {
    fn new(inputs: &[&'static str]) -> Self {
        Self {
            inputs: inputs.iter().copied().collect(),
            out: String::new(),
            hook: None,
        }
    }
}

impl Prompter for Script {
    fn line(&mut self, prompt: &str) -> io::Result<Option<String>> {
        self.out.push_str(prompt);
        if self.inputs.front() == Some(&"@hook") {
            self.inputs.pop_front();
            if let Some(h) = self.hook.as_mut() {
                h();
            }
        }
        Ok(self.inputs.pop_front().map(str::to_owned))
    }
    fn secret(&mut self, prompt: &str) -> io::Result<Option<SecretString>> {
        self.out.push_str(prompt);
        Ok(self
            .inputs
            .pop_front()
            .map(|s| SecretString::from(s.to_owned())))
    }
    fn say(&mut self, text: &str) {
        self.out.push_str(text);
        self.out.push('\n');
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("pocketops-cli-{name}-{}", std::process::id()));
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

fn open_store(p: &Paths) -> SecretStore {
    let bytes = std::fs::read(&p.store).unwrap();
    SecretStore::decrypt(&bytes, &SecretString::from(PASS.to_owned())).unwrap()
}

const PVE: &str = "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://127.0.0.1:1\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\nscreens: [home, proxmox]\n";

fn existing(t: &Dir) -> Paths {
    let p = t.paths();
    let d = ConfigDir::from_paths(&p.config, &p.store);
    let lock = persist::lock(&d).unwrap();
    let mut store = SecretStore::new();
    store
        .insert("pve", SecretString::from("pve-token".to_owned()))
        .unwrap();
    persist::save(
        &lock,
        &d,
        &Config::from_yaml(PVE).unwrap(),
        &store,
        Some(&Seal::Passphrase(SecretString::from(PASS.to_owned()))),
    )
    .unwrap();
    p
}

#[test]
fn saving_elsewhere_says_the_device_will_not_use_it() {
    let t = Dir::new("elsewhere");
    let p = t.paths();
    let device = t.0.join("device/config.yaml");
    let mut s = Script::new(&[
        "y",                   // welcome
        "1",                   // Proxmox
        "",                    // name: pve
        "https://127.0.0.1:1", // URL
        "pocketops@pve!ro",    // token ID
        "tok-123",             // token
        "3",                   // test failed: continue without a working test
        PASS,
        PASS,
        "y", // save
    ]);
    assert!(
        matches!(
            setup_cli::run(&p, Some(&device), &mut s),
            Ok(Outcome::Saved)
        ),
        "{}",
        s.out
    );
    assert!(!s.out.contains("restart pocketops"), "{}", s.out);
    assert!(
        s.out.contains(&format!("Saved to {}.", p.config.display()))
            && s.out.contains(&format!(
                "pocketops on the device reads {}, so it won't use this config.",
                device.display()
            )),
        "{}",
        s.out
    );
}

#[test]
fn fresh_setup_from_empty_dir_writes_valid_pair() {
    let t = Dir::new("fresh");
    let p = t.paths();
    let mut s = Script::new(&[
        "y",                   // welcome
        "1",                   // Proxmox
        "",                    // name: pve
        "https://127.0.0.1:1", // URL
        "pocketops@pve!ro",    // token ID
        "  tok-123  ",         // token, pasted with spaces
        "3",                   // test failed: continue without a working test
        PASS,
        PASS,
        "y", // save
    ]);
    assert!(
        matches!(
            setup_cli::run(&p, Some(&p.config), &mut s),
            Ok(Outcome::Saved)
        ),
        "{}",
        s.out
    );
    let cfg = Config::from_path(&p.config).unwrap();
    assert!(cfg.sources.contains_key("pve"));
    assert_eq!(
        open_store(&p).get("pve").unwrap().expose_secret(),
        "tok-123"
    );
    assert!(
        s.out.contains("restart pocketops on the device"),
        "{}",
        s.out
    );
    // The review names the config's own value, not a different word.
    assert!(
        s.out.contains("unlock: pin (PIN or passphrase)"),
        "{}",
        s.out
    );
    assert!(
        !s.out.contains("tok-123") && !s.out.contains(PASS),
        "no secret is printed"
    );
}

#[test]
fn edit_adds_a_kuma_source() {
    let t = Dir::new("edit");
    let p = existing(&t);
    let mut s = Script::new(&[
        PASS,                  // unlock
        "1",                   // add a source
        "2",                   // Uptime Kuma
        "",                    // name: kuma
        "https://127.0.0.1:1", // URL
        "kuma-key",
        "3", // continue without a working test
        "6", // save and exit
        "y",
    ]);
    assert!(
        matches!(
            setup_cli::run(&p, Some(&p.config), &mut s),
            Ok(Outcome::Saved)
        ),
        "{}",
        s.out
    );
    let cfg = Config::from_path(&p.config).unwrap();
    assert!(cfg.sources.contains_key("kuma") && cfg.sources.contains_key("pve"));
    let store = open_store(&p);
    assert_eq!(store.get("kuma").unwrap().expose_secret(), "kuma-key");
    assert_eq!(
        store.get("pve").unwrap().expose_secret(),
        "pve-token",
        "kept"
    );
}

#[test]
fn wrong_passphrase_in_edit_is_reasked() {
    let t = Dir::new("wrong");
    let p = existing(&t);
    let before = std::fs::read(&p.config).unwrap();
    let mut s = Script::new(&["not the passphrase"]);
    assert!(matches!(
        setup_cli::run(&p, Some(&p.config), &mut s),
        Ok(Outcome::Quit)
    ));
    assert!(s.out.contains("wrong passphrase"), "{}", s.out);
    assert_eq!(std::fs::read(&p.config).unwrap(), before, "nothing written");
}

#[test]
fn eof_quits_without_writing() {
    let t = Dir::new("eof");
    let p = t.paths();
    let mut s = Script::new(&["y", "1"]);
    assert!(matches!(
        setup_cli::run(&p, Some(&p.config), &mut s),
        Ok(Outcome::Quit)
    ));
    assert!(!p.config.exists() && !p.store.exists());
}

#[test]
fn busy_lock_is_reported() {
    let t = Dir::new("busy");
    let p = t.paths();
    let _held = persist::lock(&ConfigDir::from_paths(&p.config, &p.store)).unwrap();
    let err = setup_cli::run(&p, Some(&p.config), &mut Script::new(&[])).unwrap_err();
    assert!(err.contains("already open"), "{err}");
}

#[test]
fn broken_config_prints_all_problems() {
    let t = Dir::new("broken");
    let p = t.paths();
    std::fs::create_dir_all(p.config.parent().unwrap()).unwrap();
    std::fs::write(
        &p.config,
        "unlock: none\nsources:\n  prom: { type: prometheus, url: http://prom.example.lan }\nconsole: { device: /etc/shadow }\n",
    )
    .unwrap();
    let mut s = Script::new(&[]);
    assert!(matches!(
        setup_cli::run(&p, Some(&p.config), &mut s),
        Ok(Outcome::Quit)
    ));
    assert!(s.out.contains("must use https"), "{}", s.out);
    assert!(s.out.contains("not a serial device path"), "{}", s.out);
    assert!(s.out.contains("start over"), "{}", s.out);
}

#[test]
fn a_save_that_stopped_halfway_is_reported_on_quit() {
    let t = Dir::new("halfway");
    let p = t.paths();
    let mut s = Script::new(&[
        "y",
        "1",
        "",
        "https://127.0.0.1:1",
        "pocketops@pve!ro",
        "tok-123",
        "3",
        "",
        PASS,
        PASS,
        "@hook", // block the config's temp file, so only the store is saved
        "y",
        "/quit",
        "y",
    ]);
    let blocker = p.config.with_extension("yaml.tmp");
    s.hook = Some(Box::new(move || {
        std::fs::create_dir_all(blocker.join("x")).unwrap();
    }));
    assert!(
        matches!(
            setup_cli::run(&p, Some(&p.config), &mut s),
            Ok(Outcome::Incomplete)
        ),
        "{}",
        s.out
    );
    assert!(p.store.exists() && !p.config.exists());
    assert!(!s.out.contains("nothing was saved"), "{}", s.out);
    assert!(s.out.contains("run pocketops setup again"), "{}", s.out);
}

#[test]
fn setup_needs_a_terminal() {
    assert!(setup_cli::check_terminal(true).is_ok());
    let e = setup_cli::check_terminal(false).unwrap_err();
    assert!(e.contains("ssh -t"), "{e}");
}

#[test]
fn back_and_quit_commands_work() {
    let t = Dir::new("back");
    let p = t.paths();
    // Back from the source list to the welcome, then leave.
    let mut s = Script::new(&["y", "/back", "/quit", "y"]);
    assert!(matches!(
        setup_cli::run(&p, Some(&p.config), &mut s),
        Ok(Outcome::Quit)
    ));
    assert_eq!(s.out.matches("Set up pocketops").count(), 2, "{}", s.out);
}
