//! Connection tests for the setup wizard.
//!
//! - The same adapter calls and client as the normal run (`sources::fetch`
//!   in the app), so "test passed" means "it will work".
//! - A certificate that doesn't verify is captured with the existing pin
//!   verifier and a placeholder pin that matches nothing: the handshake
//!   fails on the mismatch, so no request (and no token) is sent, and the
//!   verifier reports the fingerprint it saw. No new verifier.
//! - Where the API says what a token may do (Proxmox `/access/permissions`,
//!   Grafana `/api/access-control/user/permissions`), a token that can do
//!   more than read gets a warning. A refused check is skipped.

use std::collections::BTreeMap;

use secrecy::SecretString;
use url::Url;

use super::TestOutcome;
use crate::adapters::alertmanager::{self, AmError};
use crate::adapters::prometheus::{self, PromError};
use crate::adapters::proxmox::{self, ProxmoxError};
use crate::adapters::uptime_kuma::{self, KumaError};
use crate::config::{Auth, Config, PrometheusSource, Source, Tls, Transport};
use crate::net::{Client, Limits, NetError, SecretHeader};
use crate::secrets::SecretStore;

/// A pin no certificate has (all zeros), used only to read the fingerprint.
const NO_CERT: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Grafana's endpoint for the caller's own permissions.
const GRAFANA_PERMISSIONS: &str = "/api/access-control/user/permissions";

/// Test source `name` with each adapter's own limits.
#[must_use]
pub fn test_source(cfg: &Config, name: &str, store: &SecretStore) -> TestOutcome {
    test_source_with(cfg, name, store, None)
}

/// [`test_source`] with `limits` for every request (tests use short ones).
#[must_use]
pub fn test_source_with(
    cfg: &Config,
    name: &str,
    store: &SecretStore,
    limits: Option<Limits>,
) -> TestOutcome {
    let Some(src) = cfg.sources.get(name) else {
        return TestOutcome::Failed(format!("no source called {name}"));
    };
    let lim = |default: Limits| limits.unwrap_or(default);
    let missing = || TestOutcome::Failed("its token is not set".into());
    match src {
        Source::Proxmox(p) => {
            let Some(secret) = store.get(&p.token_secret.secret) else {
                return missing();
            };
            let client = match Client::new(&p.tls, lim(Limits::default())) {
                Ok(c) => c,
                Err(e) => return from_net(&e, &p.tls, &p.url),
            };
            match proxmox::fetch(&client, p, secret) {
                Ok(status) => TestOutcome::Ok {
                    sample: format!(
                        "{} nodes, {} guests",
                        status.nodes.len(),
                        status.guests.len()
                    ),
                    warning: proxmox_warning(&client, p, secret),
                },
                Err(ProxmoxError::Net(e)) => from_net(&e, &p.tls, &p.url),
                Err(e) => TestOutcome::Failed(e.to_string()),
            }
        }
        Source::UptimeKuma(k) => {
            let Some(secret) = store.get(&k.api_key.secret) else {
                return missing();
            };
            let client = match Client::new(&k.tls, lim(uptime_kuma::limits())) {
                Ok(c) => c,
                Err(e) => return from_net(&e, &k.tls, &k.url),
            };
            match uptime_kuma::fetch(&client, k, secret) {
                Ok(status) => TestOutcome::Ok {
                    sample: format!("{} monitors", status.monitors.len()),
                    warning: None,
                },
                Err(KumaError::Net(e)) => from_net(&e, &k.tls, &k.url),
                Err(e) => TestOutcome::Failed(e.to_string()),
            }
        }
        Source::Prometheus(p) => {
            let secret = p
                .auth
                .as_ref()
                .and_then(|a| store.get(&a.secret_ref().secret));
            if p.auth.is_some() && secret.is_none() {
                return missing();
            }
            let client = match Client::new(&p.tls, lim(Limits::default())) {
                Ok(c) => c,
                Err(e) => return from_net(&e, &p.tls, &p.url),
            };
            match prometheus::query(&client, p, secret, "vector(1)") {
                Ok(_) => TestOutcome::Ok {
                    sample: "query ok".into(),
                    warning: grafana_warning(&client, p, secret),
                },
                Err(PromError::Net(e)) => from_net(&e, &p.tls, &p.url),
                Err(e) => TestOutcome::Failed(e.to_string()),
            }
        }
        Source::Alertmanager(a) => {
            let via = a.via.as_deref().and_then(|v| match cfg.sources.get(v) {
                Some(Source::Prometheus(p)) => Some(p),
                _ => None,
            });
            let target = match alertmanager::target(a, via) {
                Ok(t) => t,
                Err(e) => return TestOutcome::Failed(e.to_string()),
            };
            let secret = target.auth.and_then(|x| store.get(&x.secret_ref().secret));
            if target.auth.is_some() && secret.is_none() {
                return missing();
            }
            let base = base_of(&target.url);
            let client = match Client::new(target.tls, lim(alertmanager::limits())) {
                Ok(c) => c,
                Err(e) => return from_net(&e, target.tls, &base),
            };
            match alertmanager::fetch(&client, &target, secret) {
                Ok(alerts) => TestOutcome::Ok {
                    sample: format!("{} firing", alerts.alerts.len()),
                    warning: None,
                },
                Err(AmError::Prom(PromError::Net(e))) => from_net(&e, target.tls, &base),
                Err(e) => TestOutcome::Failed(e.to_string()),
            }
        }
    }
}

fn base_of(url: &Url) -> Url {
    let mut u = url.clone();
    u.set_path("/");
    u.set_query(None);
    u
}

/// Map a network error to what the wizard shows. An untrusted certificate
/// (TLS failure without a pin) is answered with its fingerprint.
fn from_net(e: &NetError, tls: &Tls, url: &Url) -> TestOutcome {
    match e {
        NetError::Status {
            status: 401 | 403, ..
        } => TestOutcome::Rejected,
        NetError::Status { status: 404, .. } => TestOutcome::NotFound,
        NetError::Timeout { .. } => TestOutcome::Timeout,
        NetError::Connect { .. } => TestOutcome::Unreachable(e.to_string()),
        NetError::PinMismatch {
            expected, actual, ..
        } => TestOutcome::PinChanged {
            expected: expected.clone(),
            actual: actual.clone(),
        },
        NetError::Tls { .. } if tls.pin_sha256.is_none() => match capture_fingerprint(url) {
            Ok(fingerprint) => TestOutcome::Untrusted { fingerprint },
            Err(_) => TestOutcome::Failed(e.to_string()),
        },
        other => TestOutcome::Failed(other.to_string()),
    }
}

/// The SHA-256 fingerprint of the certificate `url`'s server presents,
/// without sending a request.
///
/// # Errors
/// The [`NetError`] if the handshake failed for another reason (no
/// connection, timeout).
pub fn capture_fingerprint(url: &Url) -> Result<String, NetError> {
    let probe = Tls {
        ca_file: None,
        pin_sha256: Some(NO_CERT.to_owned()),
    };
    let client = Client::new(&probe, Limits::default())?;
    match client.get_text(url, None) {
        Err(NetError::PinMismatch { actual, .. }) => Ok(actual),
        Err(e) => Err(e),
        Ok(_) => Err(NetError::Other {
            host: url.host_str().unwrap_or_default().to_owned(),
        }),
    }
}

/// Warn when a Proxmox token holds more than `*.Audit` privileges.
fn proxmox_warning(
    client: &Client,
    p: &crate::config::ProxmoxSource,
    secret: &SecretString,
) -> Option<String> {
    let privs = proxmox::permissions(client, p, secret).ok()?;
    let extra: Vec<String> = privs
        .into_iter()
        .filter(|p| !p.ends_with(".Audit"))
        .collect();
    (!extra.is_empty()).then(|| {
        format!(
            "this token can change things ({}); pocketops only needs PVEAuditor",
            extra.join(", ")
        )
    })
}

/// Warn when a Grafana token (Prometheus through Grafana) may write.
fn grafana_warning(
    client: &Client,
    p: &PrometheusSource,
    secret: Option<&SecretString>,
) -> Option<String> {
    if !matches!(p.transport, Transport::GrafanaProxy { .. }) {
        return None;
    }
    let (Some(Auth::Bearer(_)), Some(secret)) = (p.auth.as_ref(), secret) else {
        return None;
    };
    let url = p.url.join(GRAFANA_PERMISSIONS).ok()?;
    let perms: BTreeMap<String, serde_json::Value> = client
        .get_json(
            &url,
            Some(SecretHeader::new("Authorization", "Bearer ", secret)),
        )
        .ok()?;
    let writes: Vec<&str> = perms
        .keys()
        .map(String::as_str)
        .filter(|a| a.ends_with(":write") || a.ends_with(":create") || a.ends_with(":delete"))
        .collect();
    (!writes.is_empty()).then(|| {
        format!(
            "this token can change Grafana ({}); pocketops only needs a Viewer service account",
            writes.join(", ")
        )
    })
}
