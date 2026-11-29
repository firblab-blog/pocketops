// Test cases for .semgrep/rust-security.yml, run with `semgrep --test .semgrep/`.
// `ruleid:` marks a line that must match, `ok:` a line that must not.
// Not compiled; it only has to parse as Rust.

fn tls(builder: Builder, config: Config) {
    // ruleid: pocketops-no-insecure-tls
    let b = builder.danger_accept_invalid_certs(true);
    // ruleid: pocketops-no-insecure-tls
    let b = builder.danger_accept_invalid_hostnames(true);
    // ruleid: pocketops-no-insecure-tls
    let d = config.dangerous();
    // ruleid: pocketops-no-insecure-tls
    let t = tls.disable_verification(true);
    // ok: pocketops-no-insecure-tls
    let b = builder.https_only(true);
}

fn secrets(token: SecretString, out: &mut String) {
    // ruleid: pocketops-secret-in-format
    let s = format!("Bearer {}", token.expose_secret());
    // ruleid: pocketops-secret-in-format
    println!("token={}", token.expose_secret());
    // ruleid: pocketops-secret-in-format
    eprintln!("{} failed", token.expose_secret());
    // ruleid: pocketops-secret-in-format
    panic!("bad token {}", token.expose_secret());
    // ok: pocketops-secret-in-format
    let header = HeaderValue::from_str(token.expose_secret());
    // ok: pocketops-secret-in-format
    println!("token configured for {}", name);
    // ruleid: pocketops-secret-in-format
    let msg = format!(
        "auth {} for {}",
        token.expose_secret(),
        host
    );
}

fn urls() {
    // ruleid: pocketops-no-plain-http
    let u = "http://pve.lan:8006";
    // ok: pocketops-no-plain-http
    let u = "https://pve.lan:8006";
}

// ruleid: pocketops-no-unsafe-attribute-escape
#[allow(unsafe_code)]
fn escape() {}

fn processes(iface: &str) {
    // ruleid: pocketops-process-only-via-tools
    let c = std::process::Command::new("/usr/sbin/lldpcli");
    // ruleid: pocketops-process-only-via-tools
    let c = Command::new("sh");
    // ok: pocketops-process-only-via-tools
    let out = tools::run(&tools.lldpcli, &["-f", "json0"], TIMEOUT, MAX_OUTPUT);
    // ok: pocketops-process-only-via-tools
    let c = SubCommand::new(iface);
}
