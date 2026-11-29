//! Uptime Kuma adapter (Kuma 2.x).
//!
//! One read-only request, `GET /metrics`, authenticated with a Kuma API key
//! (Settings → API Keys) sent as Basic auth with an empty user name. API
//! keys cannot use the web interface; Kuma's full API needs the admin login,
//! which pocketops never takes.
//!
//! Only the `monitor_*` families are read. `monitor_status` is the source of
//! truth for which monitors exist (Kuma does not export paused monitors).
//! Kuma 2.x labels every sample with `monitor_id`; samples without one are
//! ignored, and a response with monitors but no IDs means Kuma 1.x.
//!
//! Certificates: an invalid certificate makes Kuma mark the monitor DOWN
//! unless the monitor ignores TLS errors (common for self-signed Proxmox), so
//! `monitor_cert_is_valid = 0` on an UP monitor is the user's choice, not a
//! problem. pocketops only warns when a *valid* certificate is close to
//! expiring.

use std::collections::BTreeMap;

use secrecy::SecretString;

use super::clean_name;
use crate::config::UptimeKumaSource;
use crate::model::{AreaStatus, Health};
use crate::net::{Client, Limits, NetError, SecretHeader};
use crate::promtext::{self, ParseError, Sample};

/// Metrics path.
pub const METRICS_PATH: &str = "/metrics";
/// Label on the HOME screen.
pub const LABEL: &str = "KUMA";
/// A valid certificate expiring within this many days is a warning.
pub const CERT_WARN_DAYS: i32 = 14;
/// Most monitors accepted.
const MAX_MONITORS: usize = 2000;
/// Most problem lines in the HOME detail list.
const MAX_DETAILS: usize = 32;

/// Network limits for `/metrics`: the default timeouts with room for large
/// installs (about 2 KiB per monitor plus the Node.js runtime metrics).
#[must_use]
pub fn limits() -> Limits {
    Limits {
        max_body: 2 * 1024 * 1024,
        ..Limits::default()
    }
}

/// Reading Uptime Kuma failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KumaError {
    /// Network or HTTP failure.
    #[error(transparent)]
    Net(#[from] NetError),
    /// The response is not valid Prometheus text.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// Monitors without `monitor_id` labels: Kuma before 2.0.
    #[error("monitors have no IDs; pocketops needs Uptime Kuma 2.0 or newer")]
    Unsupported,
    /// More monitors than accepted.
    #[error("more than {MAX_MONITORS} monitors")]
    TooManyMonitors,
    /// The source URL can't be joined with the metrics path.
    #[error("invalid source URL")]
    BadUrl,
}

/// Monitor state, from `monitor_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MonitorState {
    /// Up.
    Up,
    /// In a maintenance window (planned; not a problem).
    Maintenance,
    /// Pending (failing, but not yet past its retry count).
    Pending,
    /// Down.
    Down,
    /// A value Kuma doesn't document.
    Unknown,
}

impl MonitorState {
    fn from_value(v: f64) -> Self {
        // Exact codes only: 1 = UP, 0 = DOWN, 2 = PENDING, 3 = MAINTENANCE
        // (Kuma's HELP text).
        match whole(v, 0.0, 3.0) {
            Some(1) => Self::Up,
            Some(0) => Self::Down,
            Some(2) => Self::Pending,
            Some(3) => Self::Maintenance,
            _ => Self::Unknown,
        }
    }
}

/// `v` as an integer when it is a whole number in `lo..=hi` (bounds small
/// enough for `i32`); `None` for fractions, NaN, infinities and anything
/// out of range. Protocol codes are compared as integers, never as floats.
fn whole(v: f64, lo: f64, hi: f64) -> Option<i32> {
    // Range-checked first, so the cast cannot truncate or wrap.
    #[allow(clippy::cast_possible_truncation)]
    let n = v as i32;
    (v.is_finite() && v.fract() == 0.0 && (lo..=hi).contains(&v)).then_some(n)
}

/// One active monitor.
#[derive(Debug, Clone, PartialEq)]
pub struct Monitor {
    /// Kuma's monitor ID.
    pub id: u64,
    /// Name (control characters stripped, length-capped).
    pub name: String,
    /// State.
    pub state: MonitorState,
    /// Last response time in milliseconds (`None` when Kuma reports -1).
    pub response_ms: Option<f64>,
    /// Days until the certificate expires (HTTP(S) monitors).
    pub cert_days: Option<i32>,
    /// Whether Kuma considers the certificate valid.
    pub cert_valid: Option<bool>,
    /// Monitor type as Kuma names it (`http`, `port`, …), cleaned and
    /// capped at [`MAX_KIND`] characters.
    pub kind: Option<String>,
    /// What it checks: the URL, or the hostname and port; cleaned and
    /// capped at [`MAX_TARGET`] characters.
    pub target: Option<String>,
}

/// Longest monitor type kept.
pub const MAX_KIND: usize = 16;
/// Longest monitor target kept.
pub const MAX_TARGET: usize = 120;

/// A label's value, with Kuma's `"null"` (and empty) meaning absent.
fn present<'a>(s: &'a Sample, key: &str) -> Option<&'a str> {
    s.label(key).filter(|v| !v.is_empty() && *v != "null")
}

/// A monitor URL fit to show: scheme, host, port and path only. Kuma
/// reports the URL as it was entered, which can carry a user and password
/// or a token in the query; those never reach the screen. Not a URL:
/// `None`, rather than showing it raw.
fn shown_url(raw: &str) -> Option<String> {
    let cleaned = super::clean_capped(Some(raw), 2048)?;
    let mut url = url::Url::parse(&cleaned).ok()?;
    if url.cannot_be_a_base() {
        return None;
    }
    // Clearing them can only fail for URLs that can't have them.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    let mut shown = url.to_string();
    // A bare "/" path adds nothing on a small screen.
    if url.path() == "/" {
        shown.pop();
    }
    Some(shown)
}

/// The URL (without credentials or query), else `hostname[:port]`.
fn target(s: &Sample) -> Option<String> {
    let raw = match (present(s, "monitor_url"), present(s, "monitor_hostname")) {
        (Some(url), _) => shown_url(url)?,
        (None, Some(host)) => match present(s, "monitor_port") {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        },
        (None, None) => return None,
    };
    super::clean_capped(Some(&raw), MAX_TARGET)
}

impl Monitor {
    /// A valid certificate expiring within [`CERT_WARN_DAYS`].
    #[must_use]
    pub fn cert_expiring(&self) -> bool {
        self.cert_valid == Some(true) && self.cert_days.is_some_and(|d| d <= CERT_WARN_DAYS)
    }

    /// This monitor's health: down is critical, pending or an expiring
    /// certificate warns, maintenance is fine, an undocumented state is
    /// unknown.
    #[must_use]
    pub fn health(&self) -> Health {
        match self.state {
            MonitorState::Down => Health::Crit,
            MonitorState::Pending => Health::Warn,
            MonitorState::Unknown => Health::Unknown,
            MonitorState::Up if self.cert_expiring() => Health::Warn,
            MonitorState::Up | MonitorState::Maintenance => Health::Ok,
        }
    }
}

/// Everything read from Kuma, validated.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KumaStatus {
    /// Active monitors, worst first, then by name.
    pub monitors: Vec<Monitor>,
}

fn monitor_id(s: &Sample) -> Option<u64> {
    s.label("monitor_id")?.parse().ok()
}

fn response_ms(v: f64) -> Option<f64> {
    (v.is_finite() && (0.0..1e7).contains(&v)).then_some(v)
}

fn cert_days(v: f64) -> Option<i32> {
    whole(v, -36_500.0, 36_500.0)
}

fn cert_valid(v: f64) -> Option<bool> {
    match whole(v, 0.0, 1.0) {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    }
}

impl KumaStatus {
    /// Build from parsed samples.
    ///
    /// # Errors
    /// [`KumaError::Unsupported`] for Kuma 1.x output,
    /// [`KumaError::TooManyMonitors`] above the cap.
    pub fn from_samples(samples: &[Sample]) -> Result<Self, KumaError> {
        let mut monitors: BTreeMap<u64, Monitor> = BTreeMap::new();
        let mut without_id = false;
        for s in samples.iter().filter(|s| s.name == "monitor_status") {
            let Some(id) = monitor_id(s) else {
                without_id = true;
                continue;
            };
            if monitors.contains_key(&id) {
                continue;
            }
            if monitors.len() >= MAX_MONITORS {
                return Err(KumaError::TooManyMonitors);
            }
            monitors.insert(
                id,
                Monitor {
                    id,
                    name: clean_name(s.label("monitor_name")).unwrap_or_else(|| format!("#{id}")),
                    state: MonitorState::from_value(s.value),
                    response_ms: None,
                    cert_days: None,
                    cert_valid: None,
                    kind: super::clean_capped(present(s, "monitor_type"), MAX_KIND),
                    target: target(s),
                },
            );
        }
        if monitors.is_empty() && without_id {
            return Err(KumaError::Unsupported);
        }
        for s in samples {
            let Some(m) = monitor_id(s).and_then(|id| monitors.get_mut(&id)) else {
                continue;
            };
            match s.name.as_str() {
                "monitor_response_time" => m.response_ms = response_ms(s.value),
                "monitor_cert_days_remaining" => m.cert_days = cert_days(s.value),
                "monitor_cert_is_valid" => m.cert_valid = cert_valid(s.value),
                _ => {}
            }
        }
        let mut monitors: Vec<Monitor> = monitors.into_values().collect();
        monitors.sort_by(|a, b| {
            b.health()
                .cmp(&a.health())
                .then_with(|| a.name.cmp(&b.name))
                .then(a.id.cmp(&b.id))
        });
        Ok(Self { monitors })
    }

    /// Parse a `/metrics` body.
    ///
    /// # Errors
    /// As [`promtext::parse`] and [`KumaStatus::from_samples`].
    pub fn from_text(text: &str) -> Result<Self, KumaError> {
        let samples = promtext::parse(text, promtext::Limits::default(), |n| {
            n.starts_with("monitor_")
        })?;
        Self::from_samples(&samples)
    }

    /// The HOME-screen summary.
    #[must_use]
    pub fn area(&self) -> AreaStatus {
        if self.monitors.is_empty() {
            return AreaStatus::new(LABEL, Health::Unknown, "?", "no active monitors");
        }
        let count = |state| self.monitors.iter().filter(|m| m.state == state).count();
        let (up, down, pending, maint, unknown) = (
            count(MonitorState::Up),
            count(MonitorState::Down),
            count(MonitorState::Pending),
            count(MonitorState::Maintenance),
            count(MonitorState::Unknown),
        );
        let expiring = self.monitors.iter().filter(|m| m.cert_expiring()).count();
        let health = self
            .monitors
            .iter()
            .map(Monitor::health)
            .max()
            .unwrap_or(Health::Unknown);

        let mut parts = Vec::new();
        for (n, word) in [
            (down, "down"),
            (pending, "pending"),
            (unknown, "unknown"),
            (expiring, "cert"),
            (maint, "maint"),
        ] {
            if n > 0 {
                parts.push(format!("{n} {word}"));
            }
        }
        let summary = if parts.is_empty() {
            "all up".to_owned()
        } else {
            parts.join("  ")
        };

        // Monitors are sorted worst first, so the cap keeps the problems.
        let mut details: Vec<String> = self
            .monitors
            .iter()
            .filter_map(|m| match m.state {
                MonitorState::Down => Some(format!("{}: DOWN", m.name)),
                MonitorState::Pending => Some(format!("{}: pending", m.name)),
                MonitorState::Unknown => Some(format!("{}: status unknown", m.name)),
                MonitorState::Maintenance => Some(format!("{}: maintenance", m.name)),
                MonitorState::Up if m.cert_expiring() => Some(format!(
                    "{}: cert expires in {} d",
                    m.name,
                    m.cert_days.unwrap_or(0)
                )),
                MonitorState::Up => None,
            })
            .collect();
        if details.len() > MAX_DETAILS {
            let more = details.len() - (MAX_DETAILS - 1);
            details.truncate(MAX_DETAILS - 1);
            details.push(format!("+{more} more"));
        }
        details.push(format!("{up}/{} monitors up", self.monitors.len() - maint));

        AreaStatus::new(
            LABEL,
            health,
            format!("{up}/{}", self.monitors.len() - maint),
            summary,
        )
        .with_details(details)
    }
}

/// The HOME-screen entry when Kuma couldn't be read: always `Unknown`, with
/// a short reason and the safe error text as detail.
#[must_use]
pub fn area_from_error(err: &KumaError) -> AreaStatus {
    let summary = match err {
        KumaError::Net(NetError::Status {
            status: 401 | 403, ..
        }) => "auth failed: check the API key",
        // Typically single sign-on in front of Kuma: /metrics must be
        // reachable without it (the API key protects it).
        KumaError::Net(NetError::Redirect { .. }) => "redirected: is SSO in front of /metrics?",
        KumaError::Net(NetError::Timeout { .. } | NetError::Connect { .. }) => "unreachable",
        KumaError::Net(NetError::Tls { .. } | NetError::PinMismatch { .. }) => "TLS problem",
        KumaError::Unsupported => "needs Uptime Kuma 2.0 or newer",
        KumaError::Net(NetError::NotText { .. } | NetError::TooLarge { .. })
        | KumaError::Parse(_)
        | KumaError::TooManyMonitors => "unexpected response",
        KumaError::Net(_) | KumaError::BadUrl => "request failed",
    };
    AreaStatus::new(LABEL, Health::Unknown, "?", summary).with_details([err.to_string()])
}

/// Read `/metrics` through `client` (built for `source.tls` with
/// [`limits`]).
///
/// # Errors
/// Any [`KumaError`]; turn it into a screen entry with [`area_from_error`].
pub fn fetch(
    client: &Client,
    source: &UptimeKumaSource,
    api_key: &SecretString,
) -> Result<KumaStatus, KumaError> {
    let url = source
        .url
        .join(METRICS_PATH)
        .map_err(|_| KumaError::BadUrl)?;
    let text = client.get_text(&url, Some(SecretHeader::basic("", api_key)))?;
    KumaStatus::from_text(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/kuma/metrics.txt");

    #[test]
    fn real_kuma_2_output_maps_every_monitor() {
        let s = KumaStatus::from_text(FIXTURE).unwrap();
        assert_eq!(s.monitors.len(), 11);
        // Monitor 6 was DOWN when recorded (response time -1): worst first.
        let first = &s.monitors[0];
        assert_eq!(
            (first.id, first.state, first.response_ms),
            (6, MonitorState::Down, None)
        );
        assert_eq!(first.name, "Monitor 6");
        let m1 = s.monitors.iter().find(|m| m.id == 1).unwrap();
        assert_eq!((m1.cert_days, m1.cert_valid), (Some(75), Some(true)));
        assert_eq!(m1.response_ms, Some(205.0));
        // Port monitors have no certificate.
        let m3 = s.monitors.iter().find(|m| m.id == 3).unwrap();
        assert_eq!((m3.cert_days, m3.cert_valid), (None, None));
    }

    #[test]
    fn monitors_carry_their_type_and_target() {
        let s = KumaStatus::from_text(FIXTURE).unwrap();
        let m1 = s.monitors.iter().find(|m| m.id == 1).unwrap();
        assert_eq!(m1.kind.as_deref(), Some("http"));
        assert_eq!(m1.target.as_deref(), Some("https://host-1.example.lan"));
        // A port monitor has no URL: hostname and port.
        let m3 = s.monitors.iter().find(|m| m.id == 3).unwrap();
        assert_eq!(m3.kind.as_deref(), Some("port"));
        assert_eq!(m3.target.as_deref(), Some("192.0.2.8:22"));
    }

    fn status(labels: &[(&str, &str)]) -> Sample {
        let mut l = vec![("monitor_id".to_owned(), "7".to_owned())];
        l.extend(
            labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        Sample {
            name: "monitor_status".into(),
            labels: l,
            value: 1.0,
        }
    }

    #[test]
    fn a_target_url_never_carries_credentials_or_a_query() {
        let one = |url: &str| {
            let s = status(&[("monitor_url", url)]);
            KumaStatus::from_samples(&[s])
                .unwrap()
                .monitors
                .remove(0)
                .target
        };
        assert_eq!(
            one("https://admin:hunter2@nas.lan:5001/login?token=abc#frag").as_deref(),
            Some("https://nas.lan:5001/login")
        );
        assert_eq!(one("https://nas.lan/").as_deref(), Some("https://nas.lan"));
        // Not a URL: dropped rather than shown raw (it might hold anything).
        assert_eq!(one("user:pass@not a url"), None);
    }

    #[test]
    fn type_and_target_are_cleaned_and_capped() {
        let one = |labels: &[(&str, &str)]| {
            KumaStatus::from_samples(&[status(labels)])
                .unwrap()
                .monitors
                .remove(0)
        };
        let m = one(&[
            ("monitor_type", "null"),
            ("monitor_url", "null"),
            ("monitor_hostname", "null"),
            ("monitor_port", "null"),
        ]);
        assert_eq!((m.kind, m.target), (None, None));
        let m = one(&[("monitor_hostname", "db.lan"), ("monitor_port", "null")]);
        assert_eq!(
            m.target.as_deref(),
            Some("db.lan"),
            "no port: hostname alone"
        );
        let m = one(&[
            ("monitor_type", "http\u{1b}[31m"),
            ("monitor_hostname", "db\u{1b}[2J.lan"),
        ]);
        assert!(m.kind.as_deref().is_some_and(|k| !k.contains('\u{1b}')));
        assert!(m.target.as_deref().is_some_and(|t| !t.contains('\u{1b}')));
        let long = format!("https://{}.lan", "a".repeat(500));
        let m = one(&[("monitor_type", &"x".repeat(40)), ("monitor_url", &long)]);
        assert_eq!(m.kind.map(|k| k.chars().count()), Some(16));
        assert_eq!(m.target.map(|t| t.chars().count()), Some(120));
    }

    #[test]
    fn self_signed_cert_on_an_up_monitor_is_not_a_problem() {
        let s = KumaStatus::from_text(FIXTURE).unwrap();
        let m11 = s.monitors.iter().find(|m| m.id == 11).unwrap();
        assert_eq!((m11.state, m11.cert_valid), (MonitorState::Up, Some(false)));
        assert_eq!(m11.health(), Health::Ok);
    }

    #[test]
    fn fixture_area_is_critical_with_the_down_monitor_named() {
        let a = KumaStatus::from_text(FIXTURE).unwrap().area();
        assert_eq!(a.label, LABEL);
        assert_eq!(a.health, Health::Crit);
        assert_eq!(a.metric, "10/11");
        assert_eq!(a.summary, "1 down");
        assert_eq!(
            a.details.first().map(String::as_str),
            Some("Monitor 6: DOWN")
        );
        assert_eq!(
            a.details.last().map(String::as_str),
            Some("10/11 monitors up")
        );
    }

    fn line(id: u64, name: &str, status: f64) -> String {
        format!("monitor_status{{monitor_id=\"{id}\",monitor_name=\"{name}\"}} {status}\n")
    }

    #[test]
    fn states_map_and_maintenance_is_not_counted_against_up() {
        let text = [
            line(1, "a", 1.0),
            line(2, "b", 2.0),
            line(3, "c", 3.0),
            line(4, "d", 7.0),
        ]
        .concat();
        let s = KumaStatus::from_text(&text).unwrap();
        let state = |id| s.monitors.iter().find(|m| m.id == id).unwrap().state;
        assert_eq!(
            [state(1), state(2), state(3), state(4)],
            [
                MonitorState::Up,
                MonitorState::Pending,
                MonitorState::Maintenance,
                MonitorState::Unknown
            ]
        );
        let a = s.area();
        assert_eq!(a.health, Health::Unknown);
        assert_eq!(a.metric, "1/3");
        assert_eq!(a.summary, "1 pending  1 unknown  1 maint");
    }

    #[test]
    fn expiring_valid_certificate_warns() {
        let text = format!(
            "{}monitor_cert_days_remaining{{monitor_id=\"1\"}} 5\nmonitor_cert_is_valid{{monitor_id=\"1\"}} 1\n",
            line(1, "web", 1.0)
        );
        let a = KumaStatus::from_text(&text).unwrap().area();
        assert_eq!((a.health, a.summary.as_str()), (Health::Warn, "1 cert"));
        assert_eq!(a.details[0], "web: cert expires in 5 d");
    }

    #[test]
    fn hostile_values_are_dropped_and_names_cleaned() {
        let text = format!(
            "{}monitor_response_time{{monitor_id=\"1\"}} NaN\nmonitor_cert_days_remaining{{monitor_id=\"1\"}} 1e300\nmonitor_cert_is_valid{{monitor_id=\"1\"}} 0.5\n",
            line(1, "evil\\n\u{1b}[2Jname", 1.0)
        );
        let m = &KumaStatus::from_text(&text).unwrap().monitors[0];
        assert_eq!(m.name, "evil[2Jname");
        assert_eq!(
            (m.response_ms, m.cert_days, m.cert_valid),
            (None, None, None)
        );
    }

    #[test]
    fn kuma_1_output_without_ids_is_unsupported_and_empty_is_unknown() {
        let v1 = "monitor_status{monitor_name=\"a\"} 1\n";
        assert_eq!(KumaStatus::from_text(v1), Err(KumaError::Unsupported));
        let a = KumaStatus::from_text("# nothing\n").unwrap().area();
        assert_eq!(
            (a.health, a.summary.as_str()),
            (Health::Unknown, "no active monitors")
        );
    }

    #[test]
    fn too_many_monitors_is_an_error() {
        let text: String = (0..=u64::try_from(MAX_MONITORS).unwrap())
            .map(|i| line(i, "m", 1.0))
            .collect();
        assert_eq!(
            KumaStatus::from_text(&text),
            Err(KumaError::TooManyMonitors)
        );
    }

    #[test]
    fn errors_become_unknown_areas_with_a_short_reason() {
        let sso = KumaError::Net(NetError::Redirect {
            host: "status".into(),
            to: "https://auth".into(),
        });
        let a = area_from_error(&sso);
        assert_eq!(a.health, Health::Unknown);
        assert!(a.summary.contains("SSO"), "{}", a.summary);
        let auth = KumaError::Net(NetError::Status {
            host: "status".into(),
            status: 401,
        });
        assert!(area_from_error(&auth).summary.starts_with("auth failed"));
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_monitor_samples_validate_and_summarize(
                rows in prop::collection::vec(
                    (0u64..50, "\\PC{0,80}", prop_oneof![Just(0.0), Just(1.0), Just(2.0), Just(3.0), any::<f64>()],
                     any::<f64>(), any::<f64>(), any::<f64>()),
                    0..40)
            ) {
                let mut samples = Vec::new();
                for (id, name, status, rt, days, valid) in rows {
                    let labels = vec![("monitor_id".to_owned(), id.to_string()), ("monitor_name".to_owned(), name)];
                    for (metric, value) in [
                        ("monitor_status", status),
                        ("monitor_response_time", rt),
                        ("monitor_cert_days_remaining", days),
                        ("monitor_cert_is_valid", valid),
                    ] {
                        samples.push(Sample { name: metric.to_owned(), labels: labels.clone(), value });
                    }
                }
                let s = KumaStatus::from_samples(&samples).unwrap();
                for m in &s.monitors {
                    prop_assert!(!m.name.chars().any(char::is_control));
                    prop_assert!(m.name.chars().count() <= super::super::super::MAX_NAME);
                    prop_assert!(m.response_ms.is_none_or(|r| r.is_finite() && r >= 0.0));
                }
                let a = s.area();
                prop_assert!(a.details.len() <= MAX_DETAILS + 1);
                // HOME is never green while a monitor is not.
                if a.health == Health::Ok {
                    prop_assert!(s.monitors.iter().all(|m| m.health() == Health::Ok));
                }
            }
        }
    }
}
