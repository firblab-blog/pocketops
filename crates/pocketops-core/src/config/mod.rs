//! The pocketops configuration file (`~/.config/pocketops/config.yaml`).
//!
//! Loading is two-phase:
//! 1. **Parse** — strict serde deserialization. Unknown fields and unknown
//!    source types are rejected so typos fail loudly instead of being ignored.
//! 2. **Validate** — cross-field rules (https only, screens need a matching
//!    source, secrets need PIN unlock, …). All problems are collected and
//!    reported together so a user can fix the whole file in one pass.
//!
//! The config never contains secret *values*, only [`SecretRef`] names that
//! are resolved from the encrypted store after the PIN unlock.

mod validate;

pub(crate) use validate::{
    is_valid_name, valid_basic_user, valid_datasource_uid, valid_serial_device, valid_token_id,
};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

/// Errors from loading a config file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read config file {path}: {source}")]
    Io {
        /// Path that was attempted.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid YAML or does not match the schema.
    #[error("config does not match the pocketops schema: {0}")]
    Parse(String),
    /// The file parsed but breaks one or more validation rules.
    #[error("config has {} problem(s):\n  - {}", .0.len(), .0.join("\n  - "))]
    Invalid(Vec<String>),
}

/// Top-level configuration. `PartialEq` only: row limits are `f64`.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// How secrets are unlocked at startup.
    pub unlock: Unlock,
    /// Data sources, keyed by a user-chosen name.
    pub sources: BTreeMap<String, Source>,
    /// Optional order of HOME's source icons (named ones first). It never
    /// hides an icon: icons follow the sources (`launcher::tiles`). `home`,
    /// duplicates and screens with no source behind them are ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub screens: Vec<Screen>,
    /// HOME screen settings.
    #[serde(default, skip_serializing_if = "HomeConfig::nothing_to_write")]
    pub home: HomeConfig,
    /// K8S screen settings.
    #[serde(default, skip_serializing_if = "is_default")]
    pub k8s: K8sConfig,
    /// PORTCHECK settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portcheck: Option<PortCheck>,
    /// CONSOLE settings (required when `console` is in `screens`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<ConsoleConfig>,
    /// How often sources are read and when their data counts as stale.
    #[serde(default, skip_serializing_if = "is_default")]
    pub refresh: RefreshConfig,
    /// When an untouched, unlocked device locks itself.
    #[serde(default, skip_serializing_if = "is_default")]
    pub idle: IdleConfig,
}

/// Source types that left pocketops: push alerts are a separate app.
const REMOVED_PUSH_TYPES: [&str; 2] = ["gotify", "ntfy"];

/// The parse error to show: the library's message, except for a source type
/// that moved to pocketops-pager, which gets a message saying so.
fn parse_message(msg: &str) -> String {
    for ty in REMOVED_PUSH_TYPES {
        if msg.contains(&format!("unknown variant `{ty}`")) {
            return format!(
                "source type `{ty}` is not part of pocketops: push alerts belong to the separate pocketops-pager app"
            );
        }
    }
    msg.to_owned()
}

impl Config {
    /// Parse and validate a config from YAML text.
    ///
    /// # Errors
    /// [`ConfigError::Parse`] if the YAML does not match the schema,
    /// [`ConfigError::Invalid`] if it breaks validation rules.
    pub fn from_yaml(yaml: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_saphyr::from_str(yaml)
            .map_err(|e| ConfigError::Parse(parse_message(&e.to_string())))?;
        let problems = validate::problems(&cfg);
        if problems.is_empty() {
            Ok(cfg)
        } else {
            Err(ConfigError::Invalid(problems))
        }
    }

    /// Read, parse and validate a config file.
    ///
    /// # Errors
    /// [`ConfigError::Io`] if the file cannot be read, otherwise as
    /// [`Config::from_yaml`].
    pub fn from_path(path: &Path) -> Result<Self, ConfigError> {
        let yaml = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_yaml(&yaml)
    }

    /// Write the config as YAML that [`Config::from_yaml`] reads back to an
    /// equal config. Defaults are left out, so the file stays short.
    ///
    /// # Errors
    /// [`ConfigError::Parse`] if serialization fails (not expected for a
    /// config that was parsed or built from these types).
    pub fn to_yaml(&self) -> Result<String, ConfigError> {
        serde_saphyr::to_string(self).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    /// Names of every secret the config references, sorted and de-duplicated.
    /// These are the entries the unlock step must find in the secret store.
    pub fn secret_names(&self) -> impl Iterator<Item = &str> + '_ {
        let names: BTreeSet<&str> = self
            .sources
            .values()
            .flat_map(Source::secret_refs)
            .map(|r| r.secret.as_str())
            .collect();
        names.into_iter()
    }
}

/// How secrets are unlocked at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unlock {
    /// Ask for a PIN/passphrase on the keyboard to decrypt the secret store.
    Pin,
    /// No secret store. Only allowed when no source references a secret.
    None,
}

/// A screen, selected with the number keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Screen {
    /// One status row per area.
    Home,
    /// Firing alerts.
    Alerts,
    /// Proxmox nodes and guests.
    Proxmox,
    /// Uptime Kuma's monitors.
    Kuma,
    /// Kubernetes health from Prometheus.
    K8s,
    /// Switch port / VLAN / reachability check.
    Portcheck,
    /// Serial console.
    Console,
}

impl Screen {
    /// The name used in the config file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Home => "home",
            Self::Alerts => "alerts",
            Self::Proxmox => "proxmox",
            Self::Kuma => "kuma",
            Self::K8s => "k8s",
            Self::Portcheck => "portcheck",
            Self::Console => "console",
        }
    }
}

/// A reference to a secret stored in the encrypted store, by name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    /// Name of the entry in the secret store.
    pub secret: String,
}

/// TLS options for a source. Certificate verification is always on; there is
/// deliberately no option to disable it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// Extra CA bundle (PEM) to trust, e.g. a homelab internal CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// SHA-256 fingerprint of the server certificate, for self-signed
    /// certificates. Hex, with or without `:` separators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_sha256: Option<String>,
}

/// A data source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Source {
    /// Proxmox VE API.
    Proxmox(ProxmoxSource),
    /// Uptime Kuma.
    UptimeKuma(UptimeKumaSource),
    /// Prometheus query API.
    Prometheus(PrometheusSource),
    /// Alertmanager alerts API.
    Alertmanager(AlertmanagerSource),
}

impl Source {
    /// The `type` value used in the config file.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Proxmox(_) => "proxmox",
            Self::UptimeKuma(_) => "uptime_kuma",
            Self::Prometheus(_) => "prometheus",
            Self::Alertmanager(_) => "alertmanager",
        }
    }

    /// The source's own URL, if it has one (an Alertmanager reached `via`
    /// another source does not).
    #[must_use]
    pub const fn url(&self) -> Option<&Url> {
        match self {
            Self::Proxmox(s) => Some(&s.url),
            Self::UptimeKuma(s) => Some(&s.url),
            Self::Prometheus(s) => Some(&s.url),
            Self::Alertmanager(s) => s.url.as_ref(),
        }
    }

    /// The source's TLS options.
    #[must_use]
    pub const fn tls(&self) -> &Tls {
        match self {
            Self::Proxmox(s) => &s.tls,
            Self::UptimeKuma(s) => &s.tls,
            Self::Prometheus(s) => &s.tls,
            Self::Alertmanager(s) => &s.tls,
        }
    }

    /// Every secret this source references.
    #[must_use]
    pub fn secret_refs(&self) -> Vec<&SecretRef> {
        match self {
            Self::Proxmox(s) => vec![&s.token_secret],
            Self::UptimeKuma(s) => vec![&s.api_key],
            Self::Prometheus(s) => s.auth.iter().map(Auth::secret_ref).collect(),
            Self::Alertmanager(s) => s.auth.iter().map(Auth::secret_ref).collect(),
        }
    }
}

/// Proxmox VE API source. Use a token with the `PVEAuditor` role.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxmoxSource {
    /// Base URL, e.g. `https://pve.example.lan:8006`.
    pub url: Url,
    /// Token ID, e.g. `pocketops@pve!ro`.
    pub token_id: String,
    /// The token secret.
    pub token_secret: SecretRef,
    /// TLS options.
    #[serde(default, skip_serializing_if = "is_default")]
    pub tls: Tls,
}

/// Uptime Kuma source, read from `/metrics` with an API key (Settings →
/// API Keys). Kuma has no other read-only API: its full API needs the admin
/// login, which pocketops never takes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UptimeKumaSource {
    /// Base URL.
    pub url: Url,
    /// API key, sent as Basic auth with an empty user name.
    pub api_key: SecretRef,
    /// TLS options.
    #[serde(default, skip_serializing_if = "is_default")]
    pub tls: Tls,
}

/// Prometheus source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrometheusSource {
    /// Prometheus URL, or the Grafana URL when using `grafana_proxy`.
    pub url: Url,
    /// How queries reach Prometheus.
    #[serde(default, skip_serializing_if = "is_default")]
    pub transport: Transport,
    /// Optional authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    /// TLS options.
    #[serde(default, skip_serializing_if = "is_default")]
    pub tls: Tls,
}

/// How queries reach Prometheus/Alertmanager.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    /// Straight to the Prometheus API.
    #[default]
    Direct,
    /// Through Grafana's datasource proxy, authenticated with a Grafana
    /// service-account token.
    GrafanaProxy {
        /// UID of the Prometheus datasource in Grafana.
        datasource_uid: String,
    },
}

/// HTTP authentication.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Auth {
    /// `Authorization: Bearer <secret>`.
    Bearer(SecretRef),
    /// HTTP basic auth.
    Basic {
        /// Username (not secret).
        username: String,
        /// Password.
        password: SecretRef,
    },
}

impl Auth {
    /// The secret this auth method uses.
    #[must_use]
    pub const fn secret_ref(&self) -> &SecretRef {
        match self {
            Self::Bearer(r) | Self::Basic { password: r, .. } => r,
        }
    }
}

/// Alertmanager source: either its own `url`, or `via` a Prometheus source
/// whose transport (e.g. the Grafana proxy) it shares.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertmanagerSource {
    /// Name of a `prometheus` source using `transport: grafana_proxy` to
    /// reach Alertmanager through (its URL, auth and TLS are shared).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// UID of the Alertmanager datasource in Grafana (required with `via`;
    /// kube-prometheus-stack provisions it as `alertmanager`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datasource_uid: Option<String>,
    /// Alertmanager URL (when not using `via`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<Url>,
    /// Optional authentication (when not using `via`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    /// TLS options (when not using `via`).
    #[serde(default, skip_serializing_if = "is_default")]
    pub tls: Tls,
}

impl HomeConfig {
    /// Whether nothing in it is written back (only the ignored layout).
    fn nothing_to_write(&self) -> bool {
        self.rows.is_empty()
    }
}

/// HOME screen settings.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HomeConfig {
    /// No longer used (HOME is a launcher since U3). Still read, so older
    /// configs load; never written back.
    #[serde(default, skip_serializing)]
    pub layout: Layout,
    /// Extra PromQL-driven rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<QueryRow>,
}

/// K8S screen settings: PromQL-driven rows, for example Ready nodes, pods
/// not running and days until a certificate expires. Nothing is built in,
/// so the screen works with whatever exporters the cluster runs.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct K8sConfig {
    /// Rows in display order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<QueryRow>,
}

/// How the HOME screen arranges areas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// Pick a layout from the current state (see the frontend).
    #[default]
    Auto,
    /// One row per area: health dot, label, metric and summary.
    List,
    /// Verdict banner, then only the areas that need attention, most urgent
    /// first; healthy areas collapse into one line.
    Problems,
    /// A 3x2 grid of tiles, one big number per area. Readable at arm's
    /// length, for example on a desk stand.
    Tiles,
    /// A chip per area across the top, with the most urgent problem's
    /// details (which host, since when, URL) in a panel below.
    Chips,
    /// Two columns of small rows: up to 22 areas, for large labs.
    Dense,
}

impl Layout {
    /// Every layout, in the order the device cycles through them.
    pub const ALL: &'static [Self] = &[
        Self::Auto,
        Self::List,
        Self::Problems,
        Self::Tiles,
        Self::Chips,
        Self::Dense,
    ];

    /// The name used in the config file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::List => "list",
            Self::Problems => "problems",
            Self::Tiles => "tiles",
            Self::Chips => "chips",
            Self::Dense => "dense",
        }
    }

    /// The next layout when cycling (wraps around).
    #[must_use]
    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|l| *l == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
}

/// A PromQL-driven row (HOME or K8S). The query must return one number.
///
/// How the number is judged, at most one kind per row (checked by
/// validation):
/// - `of`: an expected total, shown as `value/of`; OK at or above it, a
///   warning when short, critical at zero.
/// - `warn_above` / `crit_above`: a count that should stay low, for example
///   pods not running (`warn_above: 0`).
/// - `warn_below` / `crit_below`: a number that should stay high, for
///   example days until a certificate expires (`warn_below: 14`).
/// - none of these: informational, any number is OK.
///
/// Limits are exclusive: `warn_above: 0` is OK at 0 and a warning at 1.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRow {
    /// Short label shown at the start of the row.
    pub label: String,
    /// Name of the `prometheus` source to query.
    pub source: String,
    /// PromQL query returning a single number.
    pub query: String,
    /// Expected total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<u64>,
    /// Warning when the value is above this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_above: Option<f64>,
    /// Critical when the value is above this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crit_above: Option<f64>,
    /// Warning when the value is below this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_below: Option<f64>,
    /// Critical when the value is below this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crit_below: Option<f64>,
}

/// Refresh timing, in seconds. Data older than `stale_after` is shown as
/// stale with its age, never as healthy.
///
/// ```yaml
/// refresh:
///   every: 60              # default 60 (10-3600)
///   stale_after: 180       # default 3 × every
///   sources:
///     pve: { every: 30 }   # per-source overrides
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshConfig {
    /// Seconds between reads of each source.
    #[serde(default = "default_every", skip_serializing_if = "is_default_every")]
    pub every: u64,
    /// Seconds after the last successful read when data is stale (default
    /// three times `every`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after: Option<u64>,
    /// Per-source overrides, by source name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sources: BTreeMap<String, SourceRefresh>,
}

/// A per-source refresh override.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRefresh {
    /// Seconds between reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every: Option<u64>,
    /// Seconds until stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after: Option<u64>,
}

const fn default_every() -> u64 {
    60
}

// Serialization helpers: leave out values that equal their defaults.
fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
const fn is_default_every(v: &u64) -> bool {
    *v == default_every()
}

impl Default for RefreshConfig {
    fn default() -> Self {
        Self {
            every: default_every(),
            stale_after: None,
            sources: BTreeMap::new(),
        }
    }
}

impl RefreshConfig {
    /// `(every, stale_after)` for the source called `name`.
    #[must_use]
    pub fn for_source(&self, name: &str) -> (std::time::Duration, std::time::Duration) {
        let o = self.sources.get(name).cloned().unwrap_or_default();
        let every = o.every.unwrap_or(self.every);
        let stale = o
            .stale_after
            .or(self.stale_after.filter(|_| o.every.is_none()))
            .unwrap_or(every.saturating_mul(3));
        (
            std::time::Duration::from_secs(every),
            std::time::Duration::from_secs(stale),
        )
    }
}

/// Idle settings. The screen turns off after the device's own screen
/// timeout (the launcher's `dark_time`, see `crate::idle`); this sets when
/// an untouched device locks itself, like pressing `L`.
///
/// ```yaml
/// idle:
///   lock_after: 600   # seconds, default 600; 0 = never; else 60-86400
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdleConfig {
    /// Seconds without a key press before locking; 0 = never.
    #[serde(default = "default_lock_after")]
    pub lock_after: u64,
}

const fn default_lock_after() -> u64 {
    600
}

impl Default for IdleConfig {
    fn default() -> Self {
        Self {
            lock_after: default_lock_after(),
        }
    }
}

impl IdleConfig {
    /// When to lock; `None` = never.
    #[must_use]
    pub const fn lock_after(&self) -> Option<std::time::Duration> {
        if self.lock_after == 0 {
            None
        } else {
            Some(std::time::Duration::from_secs(self.lock_after))
        }
    }
}

/// CONSOLE settings: the serial adapter. 8N1, no flow control.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    /// The serial device, for example `/dev/ttyUSB0` or a stable
    /// `/dev/serial/by-id/…` link.
    pub device: PathBuf,
    /// Baud rate (default 115200; network gear often uses 9600).
    #[serde(default = "default_baud", skip_serializing_if = "is_default_baud")]
    pub baud: u32,
}

const fn default_baud() -> u32 {
    115_200
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
const fn is_default_baud(v: &u32) -> bool {
    *v == default_baud()
}

/// PORTCHECK settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortCheck {
    /// Optional expected map (`docs/portcheck.md`): switch ports to their
    /// expected VLAN, per-VLAN gateway and reachability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<PathBuf>,
    /// The wired interface to check.
    #[serde(
        default = "default_interface",
        skip_serializing_if = "is_default_interface"
    )]
    pub interface: String,
}

fn default_interface() -> String {
    "eth0".to_owned()
}

fn is_default_interface(v: &str) -> bool {
    v == "eth0"
}
