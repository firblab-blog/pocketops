//! Alertmanager adapter: the firing alerts behind the ALERTS screen and the
//! HOME `ALERTS` row.
//!
//! One read-only request, `GET /api/v2/alerts`, asking Alertmanager for
//! active alerts only (silenced, inhibited and unprocessed ones are left
//! out, so the list is what still needs a human). It goes straight to
//! Alertmanager (`url`), or `via` a Prometheus source that uses Grafana's
//! datasource proxy, sharing its URL, token and TLS settings.
//!
//! Severity: `critical`/`page` is critical, `warning`/`warn` a warning, and
//! `info`/`none` (such as kube-prometheus-stack's always-firing `Watchdog`)
//! is informational and never raises the HOME row. Any other or missing
//! severity is treated as a warning: an alert nobody classified still needs
//! a look.

use std::collections::BTreeMap;

use secrecy::SecretString;
use serde::Deserialize;

use super::prometheus::{self, PromError};
use super::{clean_name, parse_rfc3339};
use crate::config::{AlertmanagerSource, Auth, PrometheusSource, Tls};
use crate::model::{AreaStatus, Health};
use crate::net::{Client, Limits, NetError, SecretHeader};

/// Alertmanager v2 alerts path.
pub const ALERTS_PATH: &str = "/api/v2/alerts";
/// Label on the HOME screen.
pub const LABEL: &str = "ALERTS";
/// Most alerts accepted.
const MAX_ALERTS: usize = 5000;
/// Longest summary kept.
const MAX_SUMMARY: usize = 200;
/// Most problem lines in the HOME detail list.
const MAX_DETAILS: usize = 32;

/// Network limits: alert storms are when this matters most, so the body
/// may use the full ceiling.
#[must_use]
pub fn limits() -> Limits {
    Limits {
        max_body: crate::net::MAX_BODY_CEILING,
        ..Limits::default()
    }
}

/// Reading Alertmanager failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AmError {
    /// Network, HTTP or URL failure (shared with the Prometheus adapter).
    #[error(transparent)]
    Prom(#[from] PromError),
    /// The config does not describe a reachable Alertmanager.
    #[error("{0}")]
    Config(&'static str),
    /// More alerts than accepted.
    #[error("more than {MAX_ALERTS} alerts")]
    TooManyAlerts,
}

impl From<NetError> for AmError {
    fn from(e: NetError) -> Self {
        Self::Prom(PromError::Net(e))
    }
}

/// Where to send the request: URL, credentials and TLS, resolved from an
/// Alertmanager source and (with `via`) its Prometheus source.
#[derive(Debug, Clone)]
pub struct Target<'a> {
    /// The alerts URL, query included.
    pub url: url::Url,
    /// Authentication.
    pub auth: Option<&'a Auth>,
    /// TLS settings for the client.
    pub tls: &'a Tls,
}

/// Resolve the request target. `via` must be the source named in
/// `source.via` (config validation guarantees it is a Prometheus source
/// using the Grafana proxy).
///
/// # Errors
/// [`AmError::Config`] when the pieces don't fit; [`PromError::BadUrl`]
/// when the URL can't be built.
pub fn target<'a>(
    source: &'a AlertmanagerSource,
    via: Option<&'a PrometheusSource>,
) -> Result<Target<'a>, AmError> {
    let (mut url, auth, tls) = match (&source.url, &source.via, via) {
        (Some(url), None, _) => (
            url.join(ALERTS_PATH).map_err(|_| PromError::BadUrl)?,
            source.auth.as_ref(),
            &source.tls,
        ),
        (None, Some(_), Some(prom)) => {
            let uid = source
                .datasource_uid
                .as_deref()
                .ok_or(AmError::Config("datasource_uid is required with via"))?;
            // Same shape as the Prometheus proxy URL, for the Alertmanager
            // datasource. The UID is validated by config.
            let proxied = PrometheusSource {
                url: prom.url.clone(),
                transport: crate::config::Transport::GrafanaProxy {
                    datasource_uid: uid.to_owned(),
                },
                auth: None,
                tls: Tls::default(),
            };
            (
                prometheus::api_url(&proxied, ALERTS_PATH)?,
                prom.auth.as_ref(),
                &prom.tls,
            )
        }
        _ => return Err(AmError::Config("set exactly one of url or via")),
    };
    url.query_pairs_mut()
        .append_pair("active", "true")
        .append_pair("silenced", "false")
        .append_pair("inhibited", "false")
        .append_pair("unprocessed", "false");
    Ok(Target { url, auth, tls })
}

/// How serious an alert is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// `info` or `none`: shown, never raises HOME.
    Info,
    /// `warning`, or any severity pocketops doesn't know.
    Warning,
    /// `critical` or `page`.
    Critical,
}

impl Severity {
    fn from_label(s: Option<&str>) -> Self {
        match s.map(str::to_ascii_lowercase).as_deref() {
            Some("critical" | "page") => Self::Critical,
            Some("info" | "none") => Self::Info,
            _ => Self::Warning,
        }
    }

    /// Health for the HOME row.
    #[must_use]
    pub const fn health(self) -> Health {
        match self {
            Self::Critical => Health::Crit,
            Self::Warning => Health::Warn,
            Self::Info => Health::Ok,
        }
    }

    /// Short tag for lists.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Critical => "CRIT",
            Self::Warning => "WARN",
            Self::Info => "info",
        }
    }
}

/// One firing alert, validated.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    /// `alertname` (cleaned).
    pub name: String,
    /// Severity.
    pub severity: Severity,
    /// `annotations.summary` (cleaned, capped), if any.
    pub summary: Option<String>,
    /// When it started firing (Unix seconds), if the timestamp is valid.
    pub starts_at: Option<i64>,
}

/// Every firing alert, worst first, then newest first.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Alerts {
    /// The alerts.
    pub alerts: Vec<Alert>,
}

#[derive(Deserialize)]
struct RawAlert {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    #[serde(rename = "startsAt", default)]
    starts_at: Option<String>,
}

fn summary(s: &str) -> Option<String> {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let capped: String = cleaned.chars().take(MAX_SUMMARY).collect();
    (!capped.is_empty()).then_some(capped)
}

impl Alerts {
    fn from_raw(raw: Vec<RawAlert>) -> Result<Self, AmError> {
        if raw.len() > MAX_ALERTS {
            return Err(AmError::TooManyAlerts);
        }
        let mut alerts: Vec<Alert> = raw
            .into_iter()
            .map(|r| Alert {
                name: clean_name(r.labels.get("alertname").map(String::as_str))
                    .unwrap_or_else(|| "(unnamed alert)".to_owned()),
                severity: Severity::from_label(r.labels.get("severity").map(String::as_str)),
                summary: r.annotations.get("summary").and_then(|s| summary(s)),
                starts_at: r.starts_at.as_deref().and_then(parse_rfc3339),
            })
            .collect();
        alerts.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(b.starts_at.cmp(&a.starts_at))
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(Self { alerts })
    }

    /// Parse an `/api/v2/alerts` body.
    ///
    /// # Errors
    /// [`AmError`] for JSON that isn't an alert list or is too large.
    pub fn from_json(body: &[u8]) -> Result<Self, AmError> {
        let raw: Vec<RawAlert> = serde_json::from_slice(body).map_err(|e| NetError::Parse {
            host: "-".into(),
            line: e.line(),
            column: e.column(),
        })?;
        Self::from_raw(raw)
    }

    /// The HOME-screen summary at `now` (Unix seconds). `since` is how long
    /// the oldest critical or warning alert has been firing.
    #[must_use]
    pub fn area_at(&self, now: i64) -> AreaStatus {
        let count = |s| self.alerts.iter().filter(|a| a.severity == s).count();
        let (crit, warn, info) = (
            count(Severity::Critical),
            count(Severity::Warning),
            count(Severity::Info),
        );
        let problems: Vec<&Alert> = self
            .alerts
            .iter()
            .filter(|a| a.severity != Severity::Info)
            .collect();
        let health = problems
            .iter()
            .map(|a| a.severity.health())
            .max()
            .unwrap_or(Health::Ok);

        let mut parts = Vec::new();
        if crit > 0 {
            parts.push(format!("{crit} crit"));
        }
        if warn > 0 {
            parts.push(format!("{warn} warn"));
        }
        let summary = if parts.is_empty() {
            "none firing".to_owned()
        } else {
            parts.join("  ")
        };

        let mut details: Vec<String> = problems
            .iter()
            .map(|a| format!("{} {}", a.severity.tag(), a.name))
            .collect();
        if details.len() > MAX_DETAILS {
            let more = details.len() - (MAX_DETAILS - 1);
            details.truncate(MAX_DETAILS - 1);
            details.push(format!("+{more} more"));
        }
        if info > 0 {
            details.push(format!("{info} informational not counted"));
        }

        let mut area = AreaStatus::new(LABEL, health, (crit + warn).to_string(), summary)
            .with_details(details);
        if let Some(oldest) = problems.iter().filter_map(|a| a.starts_at).min() {
            let age = now.saturating_sub(oldest);
            if let Ok(secs) = u64::try_from(age) {
                area = area.with_since(std::time::Duration::from_secs(secs));
            }
        }
        area
    }
}

/// The HOME-screen entry when Alertmanager couldn't be read: always
/// `Unknown`, with a short reason and the safe error text as detail.
#[must_use]
pub fn area_from_error(err: &AmError) -> AreaStatus {
    let summary = match err {
        AmError::Prom(e) => prometheus::error_summary(e),
        AmError::Config(_) => "config problem",
        AmError::TooManyAlerts => "unexpected response",
    };
    AreaStatus::new(LABEL, Health::Unknown, "?", summary).with_details([err.to_string()])
}

/// Read the firing alerts through `client` (built for `target.tls` with
/// [`limits`]).
///
/// # Errors
/// Any [`AmError`]; turn it into a screen entry with [`area_from_error`].
pub fn fetch(
    client: &Client,
    target: &Target<'_>,
    secret: Option<&SecretString>,
) -> Result<Alerts, AmError> {
    let header: Option<SecretHeader<'_>> = prometheus::auth_header(target.auth, secret)?;
    let raw: Vec<RawAlert> = client.get_json(&target.url, header)?;
    Alerts::from_raw(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SecretRef, Transport};

    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/alertmanager/alerts.json");
    /// 2026-11-17T17:10:00Z, a few minutes after the fixture was recorded.
    const NOW: i64 = 1_794_935_400;

    #[test]
    fn real_alerts_map_and_sort_worst_then_newest() {
        let a = Alerts::from_json(FIXTURE).unwrap();
        assert_eq!(a.alerts.len(), 11);
        assert_eq!(a.alerts[0].severity, Severity::Critical);
        // Newest critical first: AlertmanagerClusterFailedToSendAlerts
        // started at 01:36:34, the Kube*Down ones at 01:21.
        assert_eq!(a.alerts[0].name, "AlertmanagerClusterFailedToSendAlerts");
        assert_eq!(a.alerts.last().unwrap().name, "Watchdog");
        assert_eq!(a.alerts.last().unwrap().severity, Severity::Info);
        assert!(a.alerts.iter().all(|x| x.starts_at.is_some()));
    }

    #[test]
    fn real_alerts_area_counts_and_ignores_watchdog() {
        let area = Alerts::from_json(FIXTURE).unwrap().area_at(NOW);
        assert_eq!(area.label, LABEL);
        assert_eq!(area.health, Health::Crit);
        assert_eq!(
            (area.metric.as_str(), area.summary.as_str()),
            ("10", "4 crit  6 warn")
        );
        assert_eq!(
            area.details[0],
            "CRIT AlertmanagerClusterFailedToSendAlerts"
        );
        assert_eq!(area.details.last().unwrap(), "1 informational not counted");
        // Oldest problem: KubeControllerManagerDown at 01:21:22.
        let started = parse_rfc3339("2026-11-17T01:21:22Z").unwrap();
        let since = u64::try_from(NOW - started).unwrap();
        assert_eq!(area.since, Some(std::time::Duration::from_secs(since)));
    }

    #[test]
    fn only_info_alerts_is_ok_and_unknown_severity_warns() {
        let ok = br#"[{"labels":{"alertname":"Watchdog","severity":"none"}}]"#;
        assert_eq!(
            Alerts::from_json(ok).unwrap().area_at(NOW).health,
            Health::Ok
        );
        let odd =
            br#"[{"labels":{"alertname":"X","severity":"sev1"}},{"labels":{"alertname":"Y"}}]"#;
        let area = Alerts::from_json(odd).unwrap().area_at(NOW);
        assert_eq!((area.health, area.metric.as_str()), (Health::Warn, "2"));
        assert_eq!(Alerts::default().area_at(NOW).summary, "none firing");
    }

    #[test]
    fn hostile_text_is_cleaned_and_bad_timestamps_dropped() {
        let body = format!(
            r#"[{{"labels":{{"alertname":"evil\u001b[2Jname"}},"annotations":{{"summary":"a\nb\t{}"}},"startsAt":"yesterday"}}]"#,
            "x".repeat(500)
        );
        let a = &Alerts::from_json(body.as_bytes()).unwrap().alerts[0];
        assert_eq!(a.name, "evil[2Jname");
        let s = a.summary.as_deref().unwrap();
        assert!(
            s.starts_with("a b x") && s.chars().count() == MAX_SUMMARY,
            "{s}"
        );
        assert_eq!(a.starts_at, None);
    }

    #[test]
    fn too_many_alerts_and_wrong_shapes_are_errors() {
        let one = r#"{"labels":{"alertname":"a"}}"#;
        let many = format!("[{}]", vec![one; MAX_ALERTS + 1].join(","));
        assert_eq!(
            Alerts::from_json(many.as_bytes()),
            Err(AmError::TooManyAlerts)
        );
        assert!(Alerts::from_json(br#"{"status":"success"}"#).is_err());
        assert!(Alerts::from_json(br#"[{"labels":{"alertname":1}}]"#).is_err());
    }

    #[test]
    fn via_grafana_targets_the_alertmanager_datasource_with_filters() {
        let prom = PrometheusSource {
            url: url::Url::parse("https://grafana.example.lan").unwrap(),
            transport: Transport::GrafanaProxy {
                datasource_uid: "prometheus".into(),
            },
            auth: Some(Auth::Bearer(SecretRef {
                secret: "grafana".into(),
            })),
            tls: Tls::default(),
        };
        let am = AlertmanagerSource {
            via: Some("prom".into()),
            datasource_uid: Some("alertmanager".into()),
            url: None,
            auth: None,
            tls: Tls::default(),
        };
        let t = target(&am, Some(&prom)).unwrap();
        assert_eq!(
            t.url.as_str(),
            "https://grafana.example.lan/api/datasources/proxy/uid/alertmanager/api/v2/alerts?active=true&silenced=false&inhibited=false&unprocessed=false"
        );
        assert!(matches!(t.auth, Some(Auth::Bearer(_))));
        let missing = AlertmanagerSource {
            datasource_uid: None,
            ..am
        };
        assert!(matches!(
            target(&missing, Some(&prom)),
            Err(AmError::Config(_))
        ));
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_bytes_never_panic(body in prop::collection::vec(any::<u8>(), 0..512)) {
                let _ = Alerts::from_json(&body);
            }

            #[test]
            fn arbitrary_alerts_summarize_within_bounds(
                rows in prop::collection::vec(("\\PC{0,80}", prop::option::of("\\PC{0,10}"), "\\PC{0,300}", "\\PC{0,30}"), 0..60),
                now in any::<i64>(),
            ) {
                let raw: Vec<RawAlert> = rows.into_iter().map(|(name, sev, sum, ts)| {
                    let mut labels = BTreeMap::new();
                    labels.insert("alertname".to_owned(), name);
                    if let Some(s) = sev { labels.insert("severity".to_owned(), s); }
                    let mut annotations = BTreeMap::new();
                    annotations.insert("summary".to_owned(), sum);
                    RawAlert { labels, annotations, starts_at: Some(ts) }
                }).collect();
                let a = Alerts::from_raw(raw).unwrap();
                for x in &a.alerts {
                    prop_assert!(!x.name.chars().any(char::is_control));
                    prop_assert!(x.summary.as_ref().is_none_or(|s| s.chars().count() <= MAX_SUMMARY && !s.chars().any(char::is_control)));
                }
                let area = a.area_at(now);
                prop_assert!(area.details.len() <= MAX_DETAILS + 1);
                if area.health == Health::Ok {
                    prop_assert!(a.alerts.iter().all(|x| x.severity == Severity::Info));
                }
            }
        }
    }
}
