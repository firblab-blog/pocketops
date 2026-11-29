//! Cross-field validation rules. Each rule appends human-readable problems;
//! nothing here short-circuits, so the user sees every problem at once.

use super::{Config, QueryRow, Source, Unlock};

/// Return every validation problem in `cfg` (empty = valid).
pub(super) fn problems(cfg: &Config) -> Vec<String> {
    let mut out = Vec::new();
    for (name, source) in &cfg.sources {
        check_source(cfg, name, source, &mut out);
    }
    check_unlock(cfg, &mut out);
    check_rows(cfg, "home", &cfg.home.rows, &mut out);
    check_rows(cfg, "k8s", &cfg.k8s.rows, &mut out);
    check_refresh(cfg, &mut out);
    let lock = cfg.idle.lock_after;
    if lock != 0 && !(60..=86_400).contains(&lock) {
        out.push("idle.lock_after: must be 0 (never) or 60-86400 seconds".to_owned());
    }
    if let Some(c) = &cfg.console {
        check_console(c, &mut out);
    }
    if let Some(pc) = &cfg.portcheck
        && !crate::portcheck::observe::valid_interface(&pc.interface)
    {
        out.push(format!(
            "portcheck: `{}` is not a valid interface name (1-15 of A-Z a-z 0-9 _ . -)",
            pc.interface
        ));
    }
    out
}

pub(crate) fn is_valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Proxmox API token IDs: `user@realm!tokenname`. The ID is sent in the
/// Authorization header, so anything outside this set (spaces, CR/LF, `=`)
/// is rejected to rule out header injection.
pub(crate) fn valid_token_id(s: &str) -> bool {
    let Some((user_realm, token)) = s.split_once('!') else {
        return false;
    };
    let Some((user, realm)) = user_realm.split_once('@') else {
        return false;
    };
    let part = |p: &str| {
        (1..=64).contains(&p.len())
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    part(user) && part(realm) && part(token)
}

/// Grafana datasource UIDs: 1-40 of `A-Za-z0-9_-` (Grafana's own rule).
/// The UID becomes part of a URL path, so nothing else is allowed.
pub(crate) fn valid_datasource_uid(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Basic-auth user names: no `:` (RFC 7617) and no control characters,
/// since the name ends up in a header.
pub(crate) fn valid_basic_user(s: &str) -> bool {
    s.len() <= 128 && !s.contains(':') && !s.chars().any(char::is_control)
}

fn check_auth(name: &str, auth: Option<&super::Auth>, out: &mut Vec<String>) {
    if let Some(super::Auth::Basic { username, .. }) = auth
        && !valid_basic_user(username)
    {
        out.push(format!(
            "source `{name}`: basic auth username must not contain `:` or control characters (max 128)"
        ));
    }
}

fn check_source(cfg: &Config, name: &str, source: &Source, out: &mut Vec<String>) {
    if !is_valid_name(name) {
        out.push(format!(
            "source name `{name}` must be 1-64 characters of a-z, 0-9, `_` or `-`"
        ));
    }

    if let Some(url) = source.url()
        && url.scheme() != "https"
    {
        out.push(format!(
            "source `{name}`: url `{url}` must use https (pocketops never sends credentials or status over plain http)"
        ));
    }

    if source.tls().ca_file.is_some() && source.tls().pin_sha256.is_some() {
        out.push(format!(
            "source `{name}`: set at most one of tls.ca_file and tls.pin_sha256"
        ));
    }

    if let Some(pin) = &source.tls().pin_sha256 {
        let hex: String = pin.chars().filter(|c| *c != ':').collect();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push(format!(
                "source `{name}`: tls.pin_sha256 must be a SHA-256 fingerprint (64 hex digits, `:` separators optional)"
            ));
        }
    }

    for r in source.secret_refs() {
        if !is_valid_name(&r.secret) {
            out.push(format!(
                "source `{name}`: secret name `{}` must be 1-64 characters of a-z, 0-9, `_` or `-`",
                r.secret
            ));
        }
    }

    if let Source::Proxmox(pve) = source
        && !valid_token_id(&pve.token_id)
    {
        out.push(format!(
            "source `{name}`: token_id must look like user@realm!tokenname (letters, digits, `.`, `_`, `-`)"
        ));
    }

    if let Source::Prometheus(p) = source {
        check_auth(name, p.auth.as_ref(), out);
        if let super::Transport::GrafanaProxy { datasource_uid } = &p.transport
            && !valid_datasource_uid(datasource_uid)
        {
            out.push(format!(
                "source `{name}`: datasource_uid must be 1-40 characters of A-Z, a-z, 0-9, `_` or `-`"
            ));
        }
    }

    if let Source::Alertmanager(am) = source {
        check_auth(name, am.auth.as_ref(), out);
        match (&am.via, &am.url) {
            (Some(via), None) => {
                match cfg.sources.get(via) {
                    Some(Source::Prometheus(p))
                        if matches!(p.transport, super::Transport::GrafanaProxy { .. }) => {}
                    Some(Source::Prometheus(_)) => out.push(format!(
                        "source `{name}`: via `{via}` must use `transport: grafana_proxy` (a direct Prometheus has no Alertmanager behind it; use `url` instead)"
                    )),
                    _ => out.push(format!(
                        "source `{name}`: via `{via}` must name a `prometheus` source"
                    )),
                }
                if am.auth.is_some() || am.tls != super::Tls::default() {
                    out.push(format!(
                        "source `{name}`: auth/tls come from the `via` source; remove them here"
                    ));
                }
                match &am.datasource_uid {
                    Some(uid) if valid_datasource_uid(uid) => {}
                    Some(_) => out.push(format!(
                        "source `{name}`: datasource_uid must be 1-40 characters of A-Z, a-z, 0-9, `_` or `-`"
                    )),
                    None => out.push(format!(
                        "source `{name}`: datasource_uid is required with `via` (the Alertmanager datasource in Grafana, usually `alertmanager`)"
                    )),
                }
            }
            (None, Some(_)) => {
                if am.datasource_uid.is_some() {
                    out.push(format!(
                        "source `{name}`: datasource_uid only applies with `via`"
                    ));
                }
            }
            _ => out.push(format!(
                "source `{name}`: set exactly one of `url` or `via`"
            )),
        }
    }
}

fn check_unlock(cfg: &Config, out: &mut Vec<String>) {
    if cfg.unlock == Unlock::None {
        let names: Vec<&str> = cfg.secret_names().collect();
        if !names.is_empty() {
            out.push(format!(
                "secrets are referenced ({}) but `unlock: none` is set; use `unlock: pin`",
                names.join(", ")
            ));
        }
    }
}

fn check_rows(cfg: &Config, section: &str, rows: &[QueryRow], out: &mut Vec<String>) {
    for row in rows {
        let mut bad = |what: &str| out.push(format!("{section} row `{}`: {what}", row.label));
        if row.query.trim().is_empty() || row.query.len() > 2048 {
            bad("query must be 1-2048 characters");
        }
        if !matches!(cfg.sources.get(&row.source), Some(Source::Prometheus(_))) {
            bad(&format!(
                "source `{}` must name a `prometheus` source",
                row.source
            ));
        }
        let above = row.warn_above.is_some() || row.crit_above.is_some();
        let below = row.warn_below.is_some() || row.crit_below.is_some();
        if usize::from(row.of.is_some()) + usize::from(above) + usize::from(below) > 1 {
            bad("use only one of `of`, `*_above` or `*_below`");
        }
        let limits = [
            row.warn_above,
            row.crit_above,
            row.warn_below,
            row.crit_below,
        ];
        if limits.iter().flatten().any(|v| !v.is_finite()) {
            bad("limits must be finite numbers");
        }
        if let (Some(w), Some(c)) = (row.warn_above, row.crit_above)
            && w >= c
        {
            bad("`warn_above` must be less than `crit_above`");
        }
        if let (Some(w), Some(c)) = (row.warn_below, row.crit_below)
            && w <= c
        {
            bad("`warn_below` must be greater than `crit_below`");
        }
    }
}

/// Serial device paths: USB adapters (`ttyUSB*`, `ttyACM*`), on-board UARTs
/// (`ttyAMA*`, `ttyS*`) or a stable `/dev/serial/by-id|by-path/` link.
/// Nothing else, so a config can't point the console at another device.
pub(crate) fn valid_serial_device(p: &std::path::Path) -> bool {
    let Some(s) = p.to_str() else {
        return false;
    };
    let numbered = |prefix: &str| {
        s.strip_prefix(prefix)
            .is_some_and(|n| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let link = |prefix: &str| {
        s.strip_prefix(prefix).is_some_and(|n| {
            (1..=200).contains(&n.len())
                && n != "."
                && n != ".."
                && n.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'+')
                })
        })
    };
    ["/dev/ttyUSB", "/dev/ttyACM", "/dev/ttyAMA", "/dev/ttyS"]
        .into_iter()
        .any(numbered)
        || link("/dev/serial/by-id/")
        || link("/dev/serial/by-path/")
}

// The list lives in core::console::serial; repeated here because the
// console module is Unix-only and config isn't.
const BAUD_RATES: &[u32] = &[
    1200, 2400, 4800, 9600, 19200, 38400, 57600, 115_200, 230_400, 460_800, 921_600,
];

fn check_console(c: &super::ConsoleConfig, out: &mut Vec<String>) {
    if !valid_serial_device(&c.device) {
        out.push(format!(
            "console: `{}` is not a serial device path (/dev/ttyUSB*, /dev/ttyACM*, /dev/ttyAMA*, /dev/ttyS* or /dev/serial/by-id/...)",
            c.device.display()
        ));
    }
    if !BAUD_RATES.contains(&c.baud) {
        out.push(format!("console: unsupported baud rate {}", c.baud));
    }
}

fn check_refresh(cfg: &Config, out: &mut Vec<String>) {
    let r = &cfg.refresh;
    for name in r.sources.keys() {
        if !cfg.sources.contains_key(name) {
            out.push(format!("refresh: `{name}` is not a source"));
        }
    }
    let mut names: Vec<&str> = vec![""];
    names.extend(r.sources.keys().map(String::as_str));
    for name in names {
        let (every, stale) = r.for_source(name);
        let at = if name.is_empty() {
            "refresh".to_owned()
        } else {
            format!("refresh `{name}`")
        };
        if !(10..=3600).contains(&every.as_secs()) {
            out.push(format!("{at}: `every` must be 10-3600 seconds"));
        }
        if stale <= every || stale.as_secs() > 86_400 {
            out.push(format!(
                "{at}: `stale_after` must be more than `every` and at most 86400 seconds"
            ));
        }
    }
}
