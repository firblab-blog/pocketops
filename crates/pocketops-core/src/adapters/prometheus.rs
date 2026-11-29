//! Prometheus adapter: instant queries for HOME rows (and, later, the K8S
//! screen).
//!
//! One read-only request per query, `GET /api/v1/query?query=…`, either
//! straight to Prometheus or through Grafana's datasource proxy
//! (`/api/datasources/proxy/uid/<uid>/api/v1/query`) with a Grafana Viewer
//! service-account token. Grafana's newer query API is POST-only, and
//! pocketops never sends POST, so the GET proxy route is used.
//!
//! Results are validated: sample values use Prometheus' own number syntax,
//! series counts are capped, and label values are cleaned before they can
//! reach the screen.

use std::collections::BTreeMap;

use secrecy::SecretString;
use serde::Deserialize;

use super::clean_name;
use crate::config::{Auth, PrometheusSource, QueryRow, Transport};
use crate::model::{AreaStatus, Health};
use crate::net::{Client, NetError, SecretHeader};
use crate::promtext::parse_value;

/// Prometheus instant-query path.
pub const QUERY_PATH: &str = "/api/v1/query";
/// Most series accepted from one query.
const MAX_SERIES: usize = 1000;

/// Reading Prometheus failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PromError {
    /// Network or HTTP failure.
    #[error(transparent)]
    Net(#[from] NetError),
    /// The source URL can't be joined with the API path.
    #[error("invalid source URL")]
    BadUrl,
    /// `auth` is configured but no secret was supplied.
    #[error("the source's secret is not unlocked")]
    MissingSecret,
    /// Prometheus answered, but not with a usable result.
    #[error("unexpected query result: {0}")]
    Unexpected(&'static str),
    /// More series than accepted.
    #[error("query returned more than {MAX_SERIES} series")]
    TooManySeries,
}

/// One series of a vector result.
#[derive(Debug, Clone, PartialEq)]
pub struct Series {
    /// Labels (values cleaned and length-capped).
    pub labels: BTreeMap<String, String>,
    /// Sample value.
    pub value: f64,
}

/// A validated instant-query result.
#[derive(Debug, Clone, PartialEq)]
pub enum QueryValue {
    /// A scalar.
    Scalar(f64),
    /// An instant vector.
    Vector(Vec<Series>),
}

impl QueryValue {
    /// The one number a HOME row shows: a scalar, or a vector with exactly
    /// one series.
    ///
    /// # Errors
    /// A short reason when there is no single number.
    pub fn single(&self) -> Result<f64, &'static str> {
        match self {
            Self::Scalar(v) => Ok(*v),
            Self::Vector(s) if s.len() == 1 => Ok(s[0].value),
            Self::Vector(s) if s.is_empty() => Err("no data"),
            Self::Vector(_) => Err("several series: wrap the query in sum()"),
        }
    }
}

#[derive(Deserialize)]
struct Envelope {
    status: String,
    data: Option<Data>,
}

#[derive(Deserialize)]
struct Data {
    #[serde(rename = "resultType")]
    result_type: String,
    result: serde_json::Value,
}

#[derive(Deserialize)]
struct RawSeries {
    #[serde(default)]
    metric: BTreeMap<String, String>,
    value: (f64, String),
}

fn value(raw: &str) -> Result<f64, PromError> {
    parse_value(raw).ok_or(PromError::Unexpected("a sample value is not a number"))
}

fn from_envelope(env: Envelope) -> Result<QueryValue, PromError> {
    if env.status != "success" {
        return Err(PromError::Unexpected("status is not success"));
    }
    let data = env.data.ok_or(PromError::Unexpected("no data"))?;
    match data.result_type.as_str() {
        "scalar" => {
            let (_, v): (f64, String) = serde_json::from_value(data.result)
                .map_err(|_| PromError::Unexpected("malformed scalar"))?;
            Ok(QueryValue::Scalar(value(&v)?))
        }
        "vector" => {
            let raw: Vec<RawSeries> = serde_json::from_value(data.result)
                .map_err(|_| PromError::Unexpected("malformed vector"))?;
            if raw.len() > MAX_SERIES {
                return Err(PromError::TooManySeries);
            }
            let series = raw
                .into_iter()
                .map(|r| {
                    Ok(Series {
                        labels: r
                            .metric
                            .into_iter()
                            .filter_map(|(k, v)| {
                                Some((
                                    clean_name(Some(&k))?,
                                    clean_name(Some(&v)).unwrap_or_default(),
                                ))
                            })
                            .collect(),
                        value: value(&r.value.1)?,
                    })
                })
                .collect::<Result<Vec<_>, PromError>>()?;
            Ok(QueryValue::Vector(series))
        }
        _ => Err(PromError::Unexpected("not an instant scalar or vector")),
    }
}

/// Parse a query response body (for tests and fuzzing; [`query`] goes
/// through `core::net`, which enforces the size limit first).
///
/// # Errors
/// [`PromError::Unexpected`] or [`PromError::Net`] with a parse error.
pub fn from_json(body: &[u8]) -> Result<QueryValue, PromError> {
    let env: Envelope = serde_json::from_slice(body).map_err(|e| {
        PromError::Net(NetError::Parse {
            host: "-".into(),
            line: e.line(),
            column: e.column(),
        })
    })?;
    from_envelope(env)
}

/// The API base for a source: Prometheus itself, or Grafana's proxy for
/// the configured datasource. `path` is appended (for example
/// [`QUERY_PATH`]). The datasource UID is validated by config, so it cannot
/// change the path.
///
/// # Errors
/// [`PromError::BadUrl`] if the URL can't be built.
pub fn api_url(source: &PrometheusSource, path: &str) -> Result<url::Url, PromError> {
    let full = match &source.transport {
        Transport::Direct => path.to_owned(),
        Transport::GrafanaProxy { datasource_uid } => {
            format!("/api/datasources/proxy/uid/{datasource_uid}{path}")
        }
    };
    source.url.join(&full).map_err(|_| PromError::BadUrl)
}

/// The auth header for `auth` with `secret`.
///
/// # Errors
/// [`PromError::MissingSecret`] when `auth` is set but `secret` is not.
pub fn auth_header<'a>(
    auth: Option<&'a Auth>,
    secret: Option<&'a SecretString>,
) -> Result<Option<SecretHeader<'a>>, PromError> {
    match (auth, secret) {
        (None, _) => Ok(None),
        (Some(_), None) => Err(PromError::MissingSecret),
        (Some(Auth::Bearer(_)), Some(s)) => {
            Ok(Some(SecretHeader::new("Authorization", "Bearer ", s)))
        }
        (Some(Auth::Basic { username, .. }), Some(s)) => Ok(Some(SecretHeader::basic(username, s))),
    }
}

/// Run one instant query.
///
/// # Errors
/// Any [`PromError`]; turn it into a row with [`row_area`].
pub fn query(
    client: &Client,
    source: &PrometheusSource,
    secret: Option<&SecretString>,
    promql: &str,
) -> Result<QueryValue, PromError> {
    let mut url = api_url(source, QUERY_PATH)?;
    url.query_pairs_mut().append_pair("query", promql);
    let header = auth_header(source.auth.as_ref(), secret)?;
    let env: Envelope = client.get_json(&url, header)?;
    from_envelope(env)
}

fn fmt_number(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{v:.0}")
    } else {
        format!("{v:.2}")
    }
}

/// A HOME or K8S row from a query result, judged by the row's `of` or
/// `*_above` / `*_below` limits (see [`QueryRow`]). With none of them any
/// number is OK (informational). No data, NaN or an error is Unknown, never
/// OK.
#[must_use]
pub fn row_area(row: &QueryRow, result: &Result<QueryValue, PromError>) -> AreaStatus {
    let unknown = |summary: &str| AreaStatus::new(row.label.clone(), Health::Unknown, "?", summary);
    let value = match result {
        Err(e) => return unknown(error_summary(e)).with_details([e.to_string()]),
        Ok(v) => match v.single() {
            Ok(n) if n.is_finite() => n,
            Ok(_) => return unknown("not a number"),
            Err(reason) => return unknown(reason),
        },
    };
    let (health, summary) = judge(row, value);
    let metric = match row.of {
        Some(of) => format!("{}/{of}", fmt_number(value)),
        None => fmt_number(value),
    };
    AreaStatus::new(row.label.clone(), health, metric, summary)
}

/// The worst health any of the row's limits gives `value` (validation
/// allows one kind per row; taking the worst keeps a mixed row safe).
fn judge(row: &QueryRow, value: f64) -> (Health, String) {
    let mut worst = (Health::Ok, String::new());
    let mut consider = |h: Health, why: String| {
        if h > worst.0 {
            worst = (h, why);
        }
    };
    if let Some(of) = row.of {
        // `of` is a count from config; f64 is exact for any realistic one.
        #[allow(clippy::cast_precision_loss)]
        let target = of as f64;
        if value <= 0.0 {
            consider(Health::Crit, "short".into());
        } else if value < target {
            consider(Health::Warn, "short".into());
        }
    }
    for (limit, h) in [
        (row.crit_above, Health::Crit),
        (row.warn_above, Health::Warn),
    ] {
        if let Some(l) = limit.filter(|l| value > *l) {
            consider(h, format!("above {}", fmt_number(l)));
        }
    }
    for (limit, h) in [
        (row.crit_below, Health::Crit),
        (row.warn_below, Health::Warn),
    ] {
        if let Some(l) = limit.filter(|l| value < *l) {
            consider(h, format!("below {}", fmt_number(l)));
        }
    }
    worst
}

/// A short reason for a failed query.
#[must_use]
pub fn error_summary(e: &PromError) -> &'static str {
    match e {
        PromError::Net(NetError::Status {
            status: 401 | 403, ..
        }) => "auth failed: check the token",
        PromError::Net(NetError::Status {
            status: 400 | 422, ..
        }) => "query rejected",
        PromError::Net(NetError::Redirect { .. }) => "redirected: is SSO in front of the API?",
        PromError::Net(NetError::Timeout { .. } | NetError::Connect { .. }) => "unreachable",
        PromError::Net(NetError::Tls { .. } | NetError::PinMismatch { .. }) => "TLS problem",
        PromError::MissingSecret => "locked",
        PromError::Net(NetError::Parse { .. } | NetError::TooLarge { .. })
        | PromError::Unexpected(_)
        | PromError::TooManySeries => "unexpected response",
        PromError::Net(_) | PromError::BadUrl => "request failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretRef;

    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/prometheus/query-vector.json");

    fn row(of: Option<u64>) -> QueryRow {
        QueryRow {
            label: "K3S".into(),
            source: "prom".into(),
            query: "sum(up)".into(),
            of,
            ..QueryRow::default()
        }
    }

    #[test]
    fn real_vector_result_is_one_number() {
        let v = from_json(FIXTURE).unwrap();
        assert_eq!(v.single(), Ok(3.0));
        let a = row_area(&row(Some(3)), &Ok(v));
        assert_eq!((a.health, a.metric.as_str()), (Health::Ok, "3/3"));
    }

    #[test]
    fn of_colours_short_and_zero() {
        let v = |n: f64| Ok(QueryValue::Scalar(n));
        assert_eq!(row_area(&row(Some(3)), &v(2.0)).health, Health::Warn);
        assert_eq!(row_area(&row(Some(3)), &v(0.0)).health, Health::Crit);
        let free = row_area(&row(None), &v(1.5));
        assert_eq!((free.health, free.metric.as_str()), (Health::Ok, "1.50"));
    }

    #[test]
    fn above_limits_are_exclusive_and_crit_wins() {
        let pods = QueryRow {
            warn_above: Some(0.0),
            crit_above: Some(5.0),
            ..row(None)
        };
        let at = |n: f64| row_area(&pods, &Ok(QueryValue::Scalar(n)));
        assert_eq!((at(0.0).health, at(0.0).summary.as_str()), (Health::Ok, ""));
        assert_eq!(
            (at(1.0).health, at(1.0).summary.as_str()),
            (Health::Warn, "above 0")
        );
        assert_eq!(at(5.0).health, Health::Warn);
        assert_eq!(
            (at(6.0).health, at(6.0).summary.as_str()),
            (Health::Crit, "above 5")
        );
        assert_eq!(at(6.0).metric, "6");
    }

    #[test]
    fn below_limits_are_exclusive_and_crit_wins() {
        let certs = QueryRow {
            warn_below: Some(14.0),
            crit_below: Some(3.0),
            ..row(None)
        };
        let at = |n: f64| row_area(&certs, &Ok(QueryValue::Scalar(n)));
        assert_eq!(at(14.0).health, Health::Ok);
        assert_eq!(
            (at(13.5).health, at(13.5).summary.as_str()),
            (Health::Warn, "below 14")
        );
        assert_eq!(at(3.0).health, Health::Warn);
        assert_eq!(
            (at(2.0).health, at(2.0).summary.as_str()),
            (Health::Crit, "below 3")
        );
        assert_eq!(at(-1.0).health, Health::Crit);
    }

    #[test]
    fn no_data_nan_and_many_series_are_unknown_never_ok() {
        for body in [
            r#"{"status":"success","data":{"resultType":"vector","result":[]}}"#,
            r#"{"status":"success","data":{"resultType":"scalar","result":[1,"NaN"]}}"#,
            r#"{"status":"success","data":{"resultType":"vector","result":[
                {"metric":{"a":"1"},"value":[1,"1"]},{"metric":{"a":"2"},"value":[1,"1"]}]}}"#,
        ] {
            let a = row_area(&row(Some(1)), &from_json(body.as_bytes()));
            assert_eq!(a.health, Health::Unknown, "{body}");
        }
    }

    #[test]
    fn malformed_results_are_errors() {
        for body in [
            r#"{"status":"error","errorType":"bad_data","error":"x"}"#,
            r#"{"status":"success","data":{"resultType":"matrix","result":[]}}"#,
            r#"{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"infinity"]}]}}"#,
            r#"{"status":"success","data":{"resultType":"scalar","result":"3"}}"#,
        ] {
            assert!(from_json(body.as_bytes()).is_err(), "{body}");
        }
    }

    #[test]
    fn label_values_are_cleaned() {
        let body = r#"{"status":"success","data":{"resultType":"vector","result":[
            {"metric":{"pod":"evil\u001b[2Jpod"},"value":[1,"1"]}]}}"#;
        let QueryValue::Vector(s) = from_json(body.as_bytes()).unwrap() else {
            panic!("vector")
        };
        assert_eq!(s[0].labels["pod"], "evil[2Jpod");
    }

    #[test]
    fn grafana_proxy_url_and_encoded_query() {
        let source = PrometheusSource {
            url: url::Url::parse("https://grafana.example.lan").unwrap(),
            transport: Transport::GrafanaProxy {
                datasource_uid: "prometheus".into(),
            },
            auth: Some(Auth::Bearer(SecretRef {
                secret: "grafana".into(),
            })),
            tls: crate::config::Tls::default(),
        };
        let mut u = api_url(&source, QUERY_PATH).unwrap();
        u.query_pairs_mut()
            .append_pair("query", "sum(up{job=\"a b\"})");
        assert_eq!(
            u.as_str(),
            "https://grafana.example.lan/api/datasources/proxy/uid/prometheus/api/v1/query?query=sum%28up%7Bjob%3D%22a+b%22%7D%29"
        );
        assert_eq!(
            auth_header(source.auth.as_ref(), None).unwrap_err(),
            PromError::MissingSecret
        );
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_bytes_never_panic(body in prop::collection::vec(any::<u8>(), 0..512)) {
                let _ = from_json(&body);
            }

            #[test]
            fn arbitrary_values_never_read_as_ok_unless_finite(v in "\\PC{0,12}", of in prop::option::of(0u64..10)) {
                let body = format!(r#"{{"status":"success","data":{{"resultType":"scalar","result":[1,"{}"]}}}}"#,
                    v.replace(['\\', '"'], ""));
                let r = from_json(body.as_bytes());
                let a = row_area(&QueryRow { label: "X".into(), source: "p".into(), query: "q".into(), of, ..QueryRow::default() }, &r);
                if a.health == Health::Ok {
                    prop_assert!(r.unwrap().single().unwrap().is_finite());
                }
            }
        }
    }
}
