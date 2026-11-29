//! End-to-end tests for the Prometheus and Alertmanager adapters through a
//! local TLS server that plays Grafana's datasource proxy: the exact paths,
//! query strings and token header sent, and how failures reach the screen.

mod common;

use std::time::Duration;

use common::{Behave, http, ok_json, self_signed, serve};
use pocketops_core::adapters::{alertmanager, prometheus};
use pocketops_core::config::{
    AlertmanagerSource, Auth, PrometheusSource, QueryRow, SecretRef, Tls, Transport,
};
use pocketops_core::model::Health;
use pocketops_core::net::tls::{cert_sha256, fingerprint};
use pocketops_core::net::{Client, Limits};
use secrecy::SecretString;
use url::Url;

const QUERY: &str = include_str!("fixtures/prometheus/query-vector.json");
const ALERTS: &str = include_str!("fixtures/alertmanager/alerts.json");

fn setup(behave: Behave) -> (common::Server, PrometheusSource, Client) {
    let (cert, key) = self_signed();
    let pin = fingerprint(&cert_sha256(cert.as_ref()));
    let server = serve(cert, key, behave);
    let source = PrometheusSource {
        url: Url::parse(&format!("https://127.0.0.1:{}", server.port)).unwrap(),
        transport: Transport::GrafanaProxy {
            datasource_uid: "prometheus".into(),
        },
        auth: Some(Auth::Bearer(SecretRef {
            secret: "grafana".into(),
        })),
        tls: Tls {
            ca_file: None,
            pin_sha256: Some(pin),
        },
    };
    let client = Client::new(
        &source.tls,
        Limits {
            connect: Duration::from_secs(1),
            total: Duration::from_secs(2),
            ..alertmanager::limits()
        },
    )
    .unwrap();
    (server, source, client)
}

fn token() -> SecretString {
    SecretString::from("glsa_testtoken".to_owned())
}

fn am() -> AlertmanagerSource {
    AlertmanagerSource {
        via: Some("prom".into()),
        datasource_uid: Some("alertmanager".into()),
        url: None,
        auth: None,
        tls: Tls::default(),
    }
}

fn row() -> QueryRow {
    QueryRow {
        label: "K3S".into(),
        source: "prom".into(),
        query: "sum(kube_node_status_condition{condition=\"Ready\",status=\"true\"})".into(),
        of: Some(3),
        ..QueryRow::default()
    }
}

#[test]
fn prometheus_query_goes_through_the_grafana_proxy_with_the_bearer_token() {
    let (server, source, client) = setup(ok_json(QUERY));
    let r = prometheus::query(&client, &source, Some(&token()), &row().query);
    let area = prometheus::row_area(&row(), &r);
    assert_eq!((area.health, area.metric.as_str()), (Health::Ok, "3/3"));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let head = &requests[0];
    assert!(
        head.starts_with(
            "GET /api/datasources/proxy/uid/prometheus/api/v1/query?query=sum%28kube_node_status_condition%7Bcondition%3D%22Ready%22%2Cstatus%3D%22true%22%7D%29 HTTP/1.1\r\n"
        ),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("authorization: bearer glsa_testtoken\r\n"),
        "{head}"
    );
}

#[test]
fn alertmanager_goes_to_its_own_datasource_with_active_only_filters() {
    let (server, source, client) = setup(ok_json(ALERTS));
    let am = am();
    let target = alertmanager::target(&am, Some(&source)).unwrap();
    let alerts = alertmanager::fetch(&client, &target, Some(&token())).unwrap();
    assert_eq!(alerts.alerts.len(), 11);

    let requests = server.requests.lock().unwrap();
    let head = &requests[0];
    assert!(
        head.starts_with(
            "GET /api/datasources/proxy/uid/alertmanager/api/v2/alerts?active=true&silenced=false&inhibited=false&unprocessed=false HTTP/1.1\r\n"
        ),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("authorization: bearer glsa_testtoken\r\n")
    );
}

#[test]
fn rejected_token_reads_as_auth_failed_for_both() {
    let deny = || Behave::Respond {
        delay: Duration::ZERO,
        raw: http(
            "403 Forbidden",
            "",
            br#"{"message":"permission denied: SECRETBODY"}"#,
        ),
    };
    let (_s, source, client) = setup(deny());
    let r = prometheus::query(&client, &source, Some(&token()), "up");
    let area = prometheus::row_area(&row(), &r);
    assert!(area.summary.starts_with("auth failed"), "{}", area.summary);
    assert!(!format!("{area:?}").contains("SECRETBODY"));

    let (_s, source, client) = setup(deny());
    let am = am();
    let target = alertmanager::target(&am, Some(&source)).unwrap();
    let err = alertmanager::fetch(&client, &target, Some(&token())).unwrap_err();
    let area = alertmanager::area_from_error(&err);
    assert_eq!(area.health, Health::Unknown);
    assert!(area.summary.starts_with("auth failed"), "{}", area.summary);
}

#[test]
fn login_redirect_garbage_and_stalls_are_unknown_never_ok() {
    let cases = [
        Behave::Respond {
            delay: Duration::ZERO,
            raw: http(
                "302 Found",
                "Location: https://auth.example.lan/login\r\n",
                b"",
            ),
        },
        Behave::Respond {
            delay: Duration::ZERO,
            raw: http("200 OK", "", b"<html>Grafana login</html>"),
        },
        Behave::Respond {
            delay: Duration::ZERO,
            raw: http(
                "200 OK",
                "",
                br#"{"status":"success","data":{"resultType":"matrix","result":[]}}"#,
            ),
        },
        Behave::StallHandshake(Duration::from_secs(5)),
    ];
    for behave in cases {
        let (_s, source, client) = setup(behave);
        let r = prometheus::query(&client, &source, Some(&token()), "up");
        assert_eq!(prometheus::row_area(&row(), &r).health, Health::Unknown);
    }
}

#[test]
fn locked_secret_is_reported_without_sending_anything() {
    let (server, source, client) = setup(ok_json(QUERY));
    let r = prometheus::query(&client, &source, None, "up");
    assert_eq!(prometheus::row_area(&row(), &r).summary, "locked");
    assert!(server.requests.lock().unwrap().is_empty());
}
