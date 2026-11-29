//! The wizard's draft: the sources, secrets and screens chosen so far,
//! plus every part of an existing config the wizard doesn't edit (custom
//! PromQL rows, `refresh`, `portcheck`, `idle`), carried over unchanged.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};

use super::SetupError;
use crate::config::{
    Config, ConfigError, ConsoleConfig, HomeConfig, IdleConfig, K8sConfig, PortCheck, QueryRow,
    RefreshConfig, Screen, SecretRef, Source, Tls, Unlock,
};
use crate::secrets::{SecretStore, SecretsError};

/// The source types the wizard offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Proxmox VE (API token, `PVEAuditor`).
    Proxmox,
    /// Uptime Kuma (`/metrics` API key).
    UptimeKuma,
    /// Prometheus, direct.
    Prometheus,
    /// Prometheus through Grafana's datasource proxy (Viewer token).
    PrometheusGrafana,
    /// Alertmanager, direct.
    Alertmanager,
    /// Alertmanager through a Grafana source already in the draft.
    AlertmanagerGrafana,
}

impl Kind {
    /// Every kind, in the order the wizard lists them.
    pub const ALL: [Self; 6] = [
        Self::Proxmox,
        Self::UptimeKuma,
        Self::Prometheus,
        Self::PrometheusGrafana,
        Self::Alertmanager,
        Self::AlertmanagerGrafana,
    ];

    /// What the wizard shows.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Proxmox => "Proxmox VE",
            Self::UptimeKuma => "Uptime Kuma",
            Self::Prometheus => "Prometheus (direct)",
            Self::PrometheusGrafana => "Prometheus (via Grafana)",
            Self::Alertmanager => "Alertmanager (direct)",
            Self::AlertmanagerGrafana => "Alertmanager (via Grafana)",
        }
    }

    /// Suggested source name.
    #[must_use]
    pub const fn default_name(self) -> &'static str {
        match self {
            Self::Proxmox => "pve",
            Self::UptimeKuma => "kuma",
            Self::Prometheus => "prom",
            Self::PrometheusGrafana => "grafana",
            Self::Alertmanager | Self::AlertmanagerGrafana => "am",
        }
    }
}

/// A reference to the store entry called `name`. The wizard stores each
/// source's secret under the source's own name.
#[must_use]
pub fn secret_ref(name: &str) -> SecretRef {
    SecretRef {
        secret: name.to_owned(),
    }
}

/// What the wizard has built so far.
#[derive(Debug, Default)]
pub struct Draft {
    sources: BTreeMap<String, Source>,
    store: SecretStore,
    screens: Vec<Screen>,
    console: Option<ConsoleConfig>,
    home: HomeConfig,
    k8s: K8sConfig,
    portcheck: Option<PortCheck>,
    refresh: RefreshConfig,
    idle: IdleConfig,
}

impl Draft {
    /// An empty draft (first run).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Start from a saved config and its unlocked store.
    #[must_use]
    pub fn from_existing(cfg: Config, store: SecretStore) -> Self {
        Self {
            sources: cfg.sources,
            store,
            screens: cfg.screens,
            console: cfg.console,
            home: cfg.home,
            k8s: cfg.k8s,
            portcheck: cfg.portcheck,
            refresh: cfg.refresh,
            idle: cfg.idle,
        }
    }

    /// Names of the sources in the draft.
    pub fn source_names(&self) -> impl Iterator<Item = &str> {
        self.sources.keys().map(String::as_str)
    }

    /// The source called `name`.
    #[must_use]
    pub fn source(&self, name: &str) -> Option<&Source> {
        self.sources.get(name)
    }

    /// Add or replace a source. `secret` is stored under `name`; `None`
    /// keeps the secret already stored (editing a URL keeps the token).
    ///
    /// # Errors
    /// [`SecretsError::InvalidName`]/[`SecretsError::InvalidValue`] for a
    /// bad name or a value with a line break.
    pub fn set_source(
        &mut self,
        name: &str,
        src: Source,
        secret: Option<SecretString>,
    ) -> Result<(), SecretsError> {
        if let Some(value) = secret {
            self.store.insert(name, value)?;
        }
        self.sources.insert(name.to_owned(), src);
        Ok(())
    }

    /// Labels of what depends on source `name`: HOME and K8S rows,
    /// Alertmanager sources that read through it (`source <name>`) and its
    /// refresh override (`refresh <name>`).
    #[must_use]
    pub fn rows_using(&self, name: &str) -> Vec<String> {
        let rows = self
            .home
            .rows
            .iter()
            .chain(&self.k8s.rows)
            .filter(|r| r.source == name)
            .map(|r| r.label.clone());
        let via = self
            .sources
            .iter()
            .filter(|(_, s)| matches!(s, Source::Alertmanager(a) if a.via.as_deref() == Some(name)))
            .map(|(n, _)| format!("source {n}"));
        let refresh = self
            .refresh
            .sources
            .keys()
            .filter(|k| k.as_str() == name)
            .map(|k| format!("refresh {k}"));
        rows.chain(via).chain(refresh).collect()
    }

    /// Remove source `name`, its secret, and everything [`Self::rows_using`]
    /// lists; screens left without a source are dropped. Returns what was
    /// removed besides the source (ask the user before calling this).
    pub fn remove_source(&mut self, name: &str) -> Vec<String> {
        let removed = self.rows_using(name);
        let dependents: Vec<String> = self
            .sources
            .iter()
            .filter(|(_, s)| matches!(s, Source::Alertmanager(a) if a.via.as_deref() == Some(name)))
            .map(|(n, _)| n.clone())
            .collect();
        for n in std::iter::once(name.to_owned()).chain(dependents) {
            self.sources.remove(&n);
            self.store.remove(&n);
            self.refresh.sources.remove(&n);
        }
        self.home.rows.retain(|r| r.source != name);
        self.k8s.rows.retain(|r| r.source != name);
        let available = self.available_screens();
        self.screens.retain(|s| available.contains(s));
        removed
    }

    /// Screens that can be shown with the sources in the draft, in screen
    /// order (the same rules as config validation).
    #[must_use]
    pub fn available_screens(&self) -> Vec<Screen> {
        let has = |pred: fn(&Source) -> bool| self.sources.values().any(pred);
        [
            (Screen::Home, true),
            (
                Screen::Alerts,
                has(|s| matches!(s, Source::Alertmanager(_) | Source::UptimeKuma(_))),
            ),
            (Screen::Proxmox, has(|s| matches!(s, Source::Proxmox(_)))),
            (Screen::Kuma, has(|s| matches!(s, Source::UptimeKuma(_)))),
            (Screen::K8s, has(|s| matches!(s, Source::Prometheus(_)))),
            (Screen::Portcheck, true),
            (Screen::Console, true),
        ]
        .into_iter()
        .filter_map(|(s, ok)| ok.then_some(s))
        .collect()
    }

    /// The screens chosen, in number-key order.
    #[must_use]
    pub fn screens(&self) -> &[Screen] {
        &self.screens
    }

    /// Choose the screens.
    pub fn set_screens(&mut self, screens: Vec<Screen>) {
        self.screens = screens;
    }

    /// The console section (needed when CONSOLE is chosen).
    #[must_use]
    pub const fn console(&self) -> Option<&ConsoleConfig> {
        self.console.as_ref()
    }

    /// Set or clear the console section.
    pub fn set_console(&mut self, console: Option<ConsoleConfig>) {
        self.console = console;
    }

    /// Replace the K8S rows (the wizard offers [`k8s_presets`]).
    pub fn set_k8s_rows(&mut self, rows: Vec<QueryRow>) {
        self.k8s.rows = rows;
    }

    /// Store `value` under the secret name `name` (repair, or a source
    /// whose secret name differs from its own name).
    ///
    /// # Errors
    /// As [`SecretStore::insert`].
    pub fn set_secret(&mut self, name: &str, value: SecretString) -> Result<(), SecretsError> {
        self.store.insert(name, value)
    }

    /// Whether the store holds the secret called `name`.
    #[must_use]
    pub fn has_secret(&self, name: &str) -> bool {
        self.store.get(name).is_some()
    }

    /// Replace the TLS settings of source `name` (pin or CA file).
    pub fn set_tls(&mut self, name: &str, tls: Tls) {
        if let Some(src) = self.sources.get_mut(name) {
            *match src {
                Source::Proxmox(s) => &mut s.tls,
                Source::UptimeKuma(s) => &mut s.tls,
                Source::Prometheus(s) => &mut s.tls,
                Source::Alertmanager(s) => &mut s.tls,
            } = tls;
        }
    }

    /// A config holding only source `name` (and the Grafana source an
    /// Alertmanager reads through) with their secrets, for a connection
    /// test before anything is saved.
    ///
    /// # Errors
    /// [`SetupError::Invalid`] if that source doesn't validate.
    pub fn test_config(&self, name: &str) -> Result<(Config, SecretStore), SetupError> {
        let mut names = vec![name.to_owned()];
        if let Some(Source::Alertmanager(a)) = self.sources.get(name)
            && let Some(via) = &a.via
        {
            names.push(via.clone());
        }
        let mut sub = Self::new();
        for n in names {
            if let Some(src) = self.sources.get(&n) {
                for r in src.secret_refs() {
                    if let Some(v) = self.store.get(&r.secret) {
                        sub.store
                            .insert(&r.secret, SecretString::from(v.expose_secret().to_owned()))?;
                    }
                }
                sub.sources.insert(n, src.clone());
            }
        }
        sub.screens = vec![Screen::Home];
        sub.finish()
    }

    /// Whether any source needs a secret (then a passphrase is needed).
    #[must_use]
    pub fn needs_secrets(&self) -> bool {
        self.sources.values().any(|s| !s.secret_refs().is_empty())
    }

    /// The config and the store to save. The store holds only the secrets
    /// the config refers to, so removed sources leave no token behind.
    ///
    /// # Errors
    /// [`SetupError::Invalid`] with every validation problem.
    pub fn finish(&self) -> Result<(Config, SecretStore), SetupError> {
        let cfg = Config {
            unlock: if self.needs_secrets() {
                Unlock::Pin
            } else {
                Unlock::None
            },
            sources: self.sources.clone(),
            screens: self.screens.clone(),
            home: self.home.clone(),
            k8s: self.k8s.clone(),
            portcheck: self.portcheck.clone(),
            console: self.console.clone(),
            refresh: self.refresh.clone(),
            idle: self.idle.clone(),
        };
        let yaml = cfg
            .to_yaml()
            .map_err(|e| SetupError::Invalid(vec![e.to_string()]))?;
        let cfg = Config::from_yaml(&yaml).map_err(|e| match e {
            ConfigError::Invalid(problems) => SetupError::Invalid(problems),
            other => SetupError::Invalid(vec![other.to_string()]),
        })?;
        let mut store = SecretStore::new();
        for name in cfg.secret_names() {
            if let Some(v) = self.store.get(name) {
                store.insert(name, SecretString::from(v.expose_secret().to_owned()))?;
            }
        }
        Ok((cfg, store))
    }
}

/// K8S rows the wizard offers (each can be switched off): nodes not
/// Ready, pods stuck or failed (kube-state-metrics) and the soonest
/// certificate expiry (cert-manager).
#[must_use]
pub fn k8s_presets(source: &str) -> Vec<QueryRow> {
    let row = |label: &str, query: &str| QueryRow {
        label: label.to_owned(),
        source: source.to_owned(),
        query: query.to_owned(),
        ..QueryRow::default()
    };
    vec![
        QueryRow {
            crit_above: Some(0.0),
            ..row(
                "NOT READY",
                r#"sum(kube_node_status_condition{condition="Ready",status!="true"})"#,
            )
        },
        QueryRow {
            warn_above: Some(0.0),
            ..row(
                "PODS",
                r#"sum(kube_pod_status_phase{phase=~"Pending|Failed|Unknown"})"#,
            )
        },
        QueryRow {
            warn_below: Some(14.0),
            crit_below: Some(3.0),
            ..row(
                "CERTS",
                "min(certmanager_certificate_expiration_timestamp_seconds - time()) / 86400",
            )
        },
    ]
}

/// Serial devices present under `dev` (normally `/dev`), as the `/dev/...`
/// paths a config stores: stable `/dev/serial/by-id/` links first, then
/// the numbered devices, each accepted by config validation.
#[must_use]
pub fn serial_devices(dev: &Path) -> Vec<PathBuf> {
    let list = |rel: &str| -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = std::fs::read_dir(dev.join(rel))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .map(|n| Path::new("/dev").join(rel).join(n))
            .filter(|p| crate::config::valid_serial_device(p))
            .collect();
        found.sort();
        found
    };
    let mut out = list("serial/by-id");
    out.extend(list(""));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Screen, Source};
    use secrecy::{ExposeSecret, SecretString};

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    fn url(s: &str) -> url::Url {
        url::Url::parse(s).unwrap()
    }

    fn pve() -> Source {
        Source::Proxmox(crate::config::ProxmoxSource {
            url: url("https://pve.example.lan:8006"),
            token_id: "pocketops@pve!ro".into(),
            token_secret: secret_ref("pve"),
            tls: crate::config::Tls::default(),
        })
    }

    fn prom_grafana() -> Source {
        Source::Prometheus(crate::config::PrometheusSource {
            url: url("https://grafana.example.lan"),
            transport: crate::config::Transport::GrafanaProxy {
                datasource_uid: "prometheus".into(),
            },
            auth: Some(crate::config::Auth::Bearer(secret_ref("grafana"))),
            tls: crate::config::Tls::default(),
        })
    }

    fn am_via_grafana() -> Source {
        Source::Alertmanager(crate::config::AlertmanagerSource {
            via: Some("grafana".into()),
            datasource_uid: Some("alertmanager".into()),
            url: None,
            auth: None,
            tls: crate::config::Tls::default(),
        })
    }

    fn kuma() -> Source {
        Source::UptimeKuma(crate::config::UptimeKumaSource {
            url: url("https://kuma.example.lan"),
            api_key: secret_ref("kuma"),
            tls: crate::config::Tls::default(),
        })
    }

    #[test]
    fn finish_produces_a_valid_config_for_every_kind() {
        let mut d = Draft::new();
        d.set_source("pve", pve(), Some(secret("pve-token")))
            .unwrap();
        d.set_source("kuma", kuma(), Some(secret("kuma-key")))
            .unwrap();
        d.set_source("grafana", prom_grafana(), Some(secret("sa-token")))
            .unwrap();
        d.set_source("am", am_via_grafana(), None).unwrap();
        d.set_k8s_rows(k8s_presets("grafana"));
        let mut screens = d.available_screens();
        screens.retain(|s| *s != Screen::Console);
        d.set_screens(screens);
        let (cfg, store) = d.finish().unwrap();
        assert_eq!(cfg.unlock, crate::config::Unlock::Pin);
        assert_eq!(cfg.sources.len(), 4);
        assert_eq!(store.missing(&cfg), Vec::<&str>::new());
        assert_eq!(store.get("pve").unwrap().expose_secret(), "pve-token");
        assert_eq!(cfg.k8s.rows.len(), 3);
    }

    #[test]
    fn unmanaged_keys_are_carried_over() {
        let yaml = "unlock: pin\nsources:\n  prom:\n    type: prometheus\n    url: https://prom.example.lan\nscreens: [home, k8s, console]\nhome:\n  rows:\n    - { label: CUSTOM, source: prom, query: 'up' }\nportcheck:\n  expected: /etc/pocketops/ports.yaml\nconsole:\n  device: /dev/ttyUSB0\n  baud: 9600\nrefresh:\n  every: 30\nidle:\n  lock_after: 120\n";
        let base =
            crate::config::Config::from_yaml(&yaml.replace("unlock: pin", "unlock: none")).unwrap();
        let d = Draft::from_existing(base.clone(), SecretStore::new());
        let (cfg, _) = d.finish().unwrap();
        assert_eq!(cfg, base);
    }

    #[test]
    fn removing_a_source_drops_its_rows_and_dependents_after_confirmation() {
        let mut d = Draft::new();
        d.set_source("grafana", prom_grafana(), Some(secret("sa-token")))
            .unwrap();
        d.set_source("am", am_via_grafana(), None).unwrap();
        d.set_k8s_rows(k8s_presets("grafana"));
        d.set_screens(vec![Screen::Home, Screen::K8s, Screen::Alerts]);
        let mut using = d.rows_using("grafana");
        using.sort();
        assert_eq!(using, ["CERTS", "NOT READY", "PODS", "source am"]);
        let mut removed = d.remove_source("grafana");
        removed.sort();
        assert_eq!(removed, using);
        let (cfg, store) = d.finish().unwrap();
        assert!(cfg.sources.is_empty());
        assert_eq!(
            cfg.screens,
            [Screen::Home],
            "screens without a source are dropped"
        );
        assert_eq!(cfg.unlock, crate::config::Unlock::None);
        assert!(store.get("grafana").is_none(), "its secret is removed too");
    }

    #[test]
    fn removing_a_source_drops_its_refresh_override() {
        let yaml = "unlock: none\nsources:\n  prom:\n    type: prometheus\n    url: https://prom.example.lan\nscreens: [home]\nrefresh:\n  sources:\n    prom: { every: 30 }\n";
        let cfg = crate::config::Config::from_yaml(yaml).unwrap();
        let mut d = Draft::from_existing(cfg, SecretStore::new());
        assert!(d.rows_using("prom").contains(&"refresh prom".to_owned()));
        d.remove_source("prom");
        let (cfg, _) = d.finish().unwrap();
        assert!(cfg.refresh.sources.is_empty());
    }

    #[test]
    fn screens_offered_follow_check_screens() {
        let mut d = Draft::new();
        assert_eq!(
            d.available_screens(),
            [Screen::Home, Screen::Portcheck, Screen::Console]
        );
        d.set_source("pve", pve(), Some(secret("t"))).unwrap();
        d.set_source("kuma", kuma(), Some(secret("k"))).unwrap();
        assert_eq!(
            d.available_screens(),
            [
                Screen::Home,
                Screen::Alerts,
                Screen::Proxmox,
                Screen::Kuma,
                Screen::Portcheck,
                Screen::Console
            ]
        );
        d.set_source("grafana", prom_grafana(), Some(secret("g")))
            .unwrap();
        assert!(d.available_screens().contains(&Screen::K8s));
    }

    #[test]
    fn no_sources_gives_home_portcheck_and_unlock_none() {
        let mut d = Draft::new();
        d.set_screens(vec![Screen::Home, Screen::Portcheck]);
        let (cfg, _) = d.finish().unwrap();
        assert_eq!(cfg.unlock, crate::config::Unlock::None);
        assert_eq!(cfg.screens, [Screen::Home, Screen::Portcheck]);
    }

    #[test]
    fn the_console_section_alone_decides_the_console_icon() {
        use crate::launcher::{Tile, tiles};
        let mut d = Draft::new();
        d.set_screens(vec![Screen::Home, Screen::Console]);
        let (cfg, _) = d.finish().unwrap();
        assert!(!tiles(&cfg).contains(&Tile::Screen(Screen::Console)));
        d.set_console(Some(crate::config::ConsoleConfig {
            device: "/dev/ttyUSB0".into(),
            baud: 115_200,
        }));
        let (cfg, _) = d.finish().unwrap();
        assert!(tiles(&cfg).contains(&Tile::Screen(Screen::Console)));
    }

    #[test]
    fn keeping_a_secret_when_editing_a_source() {
        let mut d = Draft::new();
        d.set_source("pve", pve(), Some(secret("pve-token")))
            .unwrap();
        d.set_source("pve", pve(), None).unwrap(); // URL edited, token kept
        d.set_screens(vec![Screen::Home]);
        let (_, store) = d.finish().unwrap();
        assert_eq!(store.get("pve").unwrap().expose_secret(), "pve-token");
    }

    #[test]
    fn serial_devices_filters_to_accepted_paths() {
        let root = std::env::temp_dir().join(format!("pocketops-dev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("serial/by-id")).unwrap();
        for f in ["ttyUSB0", "ttyACM1", "tty1", "fb0", "ttyS0"] {
            std::fs::write(root.join(f), "").unwrap();
        }
        std::fs::write(root.join("serial/by-id/usb-FTDI_FT232R-if00-port0"), "").unwrap();
        let found = serial_devices(&root);
        assert_eq!(
            found,
            [
                "/dev/serial/by-id/usb-FTDI_FT232R-if00-port0",
                "/dev/ttyACM1",
                "/dev/ttyS0",
                "/dev/ttyUSB0",
            ]
            .map(std::path::PathBuf::from)
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
