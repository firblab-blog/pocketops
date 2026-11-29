//! Reading one source: build its client, call its adapter, and turn the
//! result into an [`Update`] for the app. Errors become safe `Unknown`
//! entries (each adapter's `area_from_error`), never a panic.
//!
//! The app's refresh workers (M10.2b) call [`fetch`] for one source on a
//! timer; this module does no threading or timing itself.

use pocketops_core::adapters::alertmanager::{self, Alerts, AmError};
use pocketops_core::adapters::prometheus::{self, PromError};
use pocketops_core::adapters::proxmox::{self, ProxmoxError, ProxmoxStatus};
use pocketops_core::adapters::uptime_kuma::{self, KumaError, KumaStatus};
use pocketops_core::config::{Config, Source};
use pocketops_core::model::{AreaStatus, Health};
use pocketops_core::net::{Client, Limits};
use pocketops_core::secrets::SecretStore;

/// A PromQL row, by its place in the config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Row {
    /// `home.rows[i]`.
    Home(usize),
    /// `k8s.rows[i]`.
    K8s(usize),
}

/// The result of reading one source.
#[derive(Debug, Clone)]
pub enum Update {
    /// A Proxmox source.
    Proxmox(Result<ProxmoxStatus, AreaStatus>),
    /// An Uptime Kuma source.
    Kuma(Result<KumaStatus, AreaStatus>),
    /// An Alertmanager source.
    Alertmanager(Result<Alerts, AreaStatus>),
    /// A Prometheus source: every row that queries it.
    Rows(Vec<(Row, AreaStatus)>),
}

impl Update {
    /// Whether the read failed (for rows: whether every row failed).
    #[must_use]
    pub fn failed(&self) -> bool {
        match self {
            Self::Proxmox(r) => r.is_err(),
            Self::Kuma(r) => r.is_err(),
            Self::Alertmanager(r) => r.is_err(),
            Self::Rows(rows) => {
                !rows.is_empty() && rows.iter().all(|(_, a)| a.health == Health::Unknown)
            }
        }
    }
}

/// The sources that get read, in config order: Proxmox, Uptime Kuma and
/// Alertmanager sources, and Prometheus sources that some row queries.
#[must_use]
pub fn polled(cfg: &Config) -> Vec<String> {
    let queried = |name: &str| {
        cfg.home
            .rows
            .iter()
            .chain(&cfg.k8s.rows)
            .any(|r| r.source == name)
    };
    cfg.sources
        .iter()
        .filter(|(name, s)| match s {
            Source::Proxmox(_) | Source::UptimeKuma(_) | Source::Alertmanager(_) => true,
            Source::Prometheus(_) => queried(name),
        })
        .map(|(name, _)| name.clone())
        .collect()
}

fn missing(label: &str, secret: &str) -> AreaStatus {
    AreaStatus::new(label, Health::Unknown, "?", "secret missing")
        .with_details([format!("`{secret}` is not in the secret store")])
}

/// Read the source called `name` once. `None` for a source that isn't
/// read (see [`polled`]).
#[must_use]
pub fn fetch(cfg: &Config, name: &str, store: &SecretStore) -> Option<Update> {
    Some(match cfg.sources.get(name)? {
        Source::Proxmox(src) => Update::Proxmox(match store.get(&src.token_secret.secret) {
            None => Err(missing(proxmox::LABEL, &src.token_secret.secret)),
            Some(secret) => Client::new(&src.tls, Limits::default())
                .map_err(ProxmoxError::Net)
                .and_then(|c| proxmox::fetch(&c, src, secret))
                .map_err(|e| proxmox::area_from_error(&e)),
        }),
        Source::UptimeKuma(src) => Update::Kuma(match store.get(&src.api_key.secret) {
            None => Err(missing(uptime_kuma::LABEL, &src.api_key.secret)),
            Some(key) => Client::new(&src.tls, uptime_kuma::limits())
                .map_err(KumaError::Net)
                .and_then(|c| uptime_kuma::fetch(&c, src, key))
                .map_err(|e| uptime_kuma::area_from_error(&e)),
        }),
        Source::Alertmanager(src) => {
            let via = src.via.as_deref().and_then(|v| match cfg.sources.get(v) {
                Some(Source::Prometheus(p)) => Some(p),
                _ => None,
            });
            let read = || -> Result<Alerts, AmError> {
                let target = alertmanager::target(src, via)?;
                let secret = target.auth.map(|a| a.secret_ref().secret.as_str());
                let secret = match secret {
                    Some(s) => Some(
                        store
                            .get(s)
                            .ok_or(AmError::Prom(PromError::MissingSecret))?,
                    ),
                    None => None,
                };
                let client = Client::new(target.tls, alertmanager::limits())
                    .map_err(|e| AmError::Prom(PromError::Net(e)))?;
                alertmanager::fetch(&client, &target, secret)
            };
            Update::Alertmanager(read().map_err(|e| alertmanager::area_from_error(&e)))
        }
        Source::Prometheus(src) => {
            let secret = src
                .auth
                .as_ref()
                .and_then(|a| store.get(&a.secret_ref().secret));
            let client = Client::new(&src.tls, Limits::default());
            let rows = cfg
                .home
                .rows
                .iter()
                .enumerate()
                .map(|(i, r)| (Row::Home(i), r))
                .chain(
                    cfg.k8s
                        .rows
                        .iter()
                        .enumerate()
                        .map(|(i, r)| (Row::K8s(i), r)),
                )
                .filter(|(_, r)| r.source == name)
                .map(|(id, r)| {
                    let result = match &client {
                        Ok(c) => prometheus::query(c, src, secret, &r.query),
                        Err(e) => Err(PromError::Net(e.clone())),
                    };
                    (id, prometheus::row_area(r, &result))
                })
                .collect();
            Update::Rows(rows)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = include_str!("../../../examples/config/full-stack.yaml");

    #[test]
    fn unqueried_prometheus_and_unknown_names_are_not_read() {
        let cfg = Config::from_yaml(CFG).unwrap();
        assert_eq!(polled(&cfg), ["am", "kuma", "prom", "pve"]);
        assert!(fetch(&cfg, "nope", &SecretStore::new()).is_none());
    }

    #[test]
    fn a_missing_secret_is_unknown_and_sends_nothing() {
        let cfg = Config::from_yaml(CFG).unwrap();
        let empty = SecretStore::new();
        for name in ["pve", "kuma", "am"] {
            let u = fetch(&cfg, name, &empty).unwrap();
            assert!(u.failed(), "{name}");
        }
        match fetch(&cfg, "pve", &empty).unwrap() {
            Update::Proxmox(Err(a)) => {
                assert_eq!(
                    (a.health, a.summary.as_str()),
                    (Health::Unknown, "secret missing")
                );
            }
            other => panic!("{other:?}"),
        }
        // Prometheus with its bearer secret missing: every row is "locked".
        match fetch(&cfg, "prom", &empty).unwrap() {
            Update::Rows(rows) => {
                assert_eq!(rows.len(), 4, "1 home + 3 k8s rows");
                assert!(rows.iter().all(|(_, a)| a.summary == "locked"));
            }
            other => panic!("{other:?}"),
        }
    }
}
