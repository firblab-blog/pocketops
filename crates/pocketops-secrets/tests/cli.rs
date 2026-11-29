//! End-to-end tests of the `pocketops-secrets` binary, non-interactive via
//! `--passphrase-file`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p =
            std::env::temp_dir().join(format!("pocketops-secrets-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, contents).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(pass: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pocketops-secrets"))
        .arg("--passphrase-file")
        .arg(pass)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn set_list_remove_round_trip_and_values_never_printed() {
    let d = Dir::new("roundtrip");
    let pass = d.file("pass", "12345678\n");
    let store = d.0.join("secrets.store");
    let s = store.to_str().unwrap();

    let out = run(&pass, &["set", s, "pve"], "token-value-123\n");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let out = run(&pass, &["set", s, "kuma"], "other-token");
    assert!(out.status.success(), "{}", text(&out.stderr));

    let out = run(&pass, &["list", s], "");
    assert!(out.status.success());
    assert_eq!(text(&out.stdout), "kuma\npve\n");
    let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!all.contains("token-value-123"));

    let out = run(&pass, &["remove", s, "pve"], "");
    assert!(out.status.success());
    assert_eq!(text(&run(&pass, &["list", s], "").stdout), "kuma\n");
}

#[cfg(unix)]
#[test]
fn store_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new("perms");
    let pass = d.file("pass", "12345678\n");
    let store = d.0.join("secrets.store");
    assert!(
        run(&pass, &["set", store.to_str().unwrap(), "x"], "v\n")
            .status
            .success()
    );
    let mode = std::fs::metadata(&store).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn wrong_passphrase_fails_without_changing_the_store() {
    let d = Dir::new("wrong");
    let good = d.file("good", "right-passphrase\n");
    let bad = d.file("bad", "wrong-passphrase\n");
    let store = d.0.join("secrets.store");
    let s = store.to_str().unwrap();
    assert!(run(&good, &["set", s, "a"], "1\n").status.success());
    let before = std::fs::read(&store).unwrap();

    let out = run(&bad, &["set", s, "b"], "2\n");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("wrong passphrase"));
    assert_eq!(std::fs::read(&store).unwrap(), before);
}

#[test]
fn multi_line_or_empty_values_are_rejected() {
    let d = Dir::new("values");
    let pass = d.file("pass", "12345678\n");
    let s = d.0.join("secrets.store");
    let s = s.to_str().unwrap();
    let out = run(&pass, &["set", s, "a"], "line1\nline2\n");
    assert!(text(&out.stderr).contains("single line"));
    let out = run(&pass, &["set", s, "a"], "");
    assert!(text(&out.stderr).contains("no value"));
}

#[test]
fn check_reports_missing_secrets_with_exit_code() {
    let d = Dir::new("check");
    let pass = d.file("pass", "12345678\n");
    let store = d.0.join("secrets.store");
    let s = store.to_str().unwrap();
    let config =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config/full-stack.yaml");
    let c = config.to_str().unwrap();
    assert!(run(&pass, &["set", s, "pve"], "v\n").status.success());
    let out = run(&pass, &["check", s, c], "");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("missing secrets: grafana, kuma"));

    for name in ["grafana", "kuma"] {
        assert!(run(&pass, &["set", s, name], "v\n").status.success());
    }
    assert!(run(&pass, &["check", s, c], "").status.success());
}

#[test]
fn bad_usage_prints_help() {
    let d = Dir::new("usage");
    let pass = d.file("pass", "12345678\n");
    let out = run(&pass, &["frobnicate"], "");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("usage: pocketops-secrets"));
}

#[test]
fn a_new_store_needs_an_8_character_passphrase() {
    let d = Dir::new("shortpass");
    let pass = d.file("pass", "1234567\n");
    let store = d.0.join("secrets.store");
    let out = run(&pass, &["set", store.to_str().unwrap(), "pve"], "token\n");
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("at least 8 characters"),
        "{}",
        text(&out.stderr)
    );
    assert!(!store.exists(), "nothing written");
}

#[test]
fn a_relative_store_path_works() {
    let d = Dir::new("relative");
    let pass = d.file("pass", "12345678\n");
    let out = Command::new(env!("CARGO_BIN_EXE_pocketops-secrets"))
        .current_dir(&d.0)
        .arg("--passphrase-file")
        .arg(&pass)
        .args(["set", "secrets.store", "pve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(b"token\n")?;
            c.wait_with_output()
        })
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(d.0.join("secrets.store").exists());
}
