//! End-to-end tests for the Uptime Kuma adapter against a local TLS server
//! that plays Kuma: the exact request and auth header it sends, and how each
//! failure (including single sign-on in front of /metrics) reaches the
//! screen.

mod common;

use std::time::Duration;

use common::{Behave, http, self_signed, serve};
use pocketops_core::adapters::uptime_kuma::{self, METRICS_PATH};
use pocketops_core::config::{SecretRef, Tls, UptimeKumaSource};
use pocketops_core::model::Health;
use pocketops_core::net::tls::{cert_sha256, fingerprint};
use pocketops_core::net::{Client, Limits};
use secrecy::SecretString;
use url::Url;

const FIXTURE: &str = include_str!("fixtures/kuma/metrics.txt");

fn respond(raw: Vec<u8>) -> Behave {
    Behave::Respond {
        delay: Duration::ZERO,
        raw,
    }
}

fn setup(behave: Behave) -> (common::Server, UptimeKumaSource, Client) {
    let (cert, key) = self_signed();
    let pin = fingerprint(&cert_sha256(cert.as_ref()));
    let server = serve(cert, key, behave);
    let source = UptimeKumaSource {
        url: Url::parse(&format!("https://127.0.0.1:{}", server.port)).unwrap(),
        api_key: SecretRef {
            secret: "kuma".into(),
        },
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
            ..uptime_kuma::limits()
        },
    )
    .unwrap();
    (server, source, client)
}

fn key() -> SecretString {
    SecretString::from("uk1_testkey".to_owned())
}

#[test]
fn fetch_sends_one_get_with_basic_api_key_auth_and_maps_the_metrics() {
    let (server, source, client) = setup(respond(http("200 OK", "", FIXTURE.as_bytes())));
    let status = uptime_kuma::fetch(&client, &source, &key()).unwrap();
    assert_eq!(status.monitors.len(), 11);
    assert_eq!(status.area().metric, "10/11");

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let head = requests[0].to_ascii_lowercase();
    assert!(
        head.starts_with(&format!("get {METRICS_PATH} http/1.1\r\n")),
        "{head}"
    );
    // base64(":uk1_testkey"): empty user, key as password.
    assert!(
        head.contains("authorization: basic onvrmv90zxn0a2v5\r\n"),
        "{head}"
    );
}

#[test]
fn rejected_key_reads_as_auth_failed_without_echoing_the_body() {
    let (_server, source, client) =
        setup(respond(http("401 Unauthorized", "", b"secret-ish body")));
    let err = uptime_kuma::fetch(&client, &source, &key()).unwrap_err();
    let area = uptime_kuma::area_from_error(&err);
    assert_eq!(area.health, Health::Unknown);
    assert!(area.summary.starts_with("auth failed"), "{}", area.summary);
    assert!(!format!("{} {:?}", area.summary, area.details).contains("secret-ish"));
}

#[test]
fn sso_redirect_is_not_followed_and_says_so() {
    let (server, source, client) = setup(respond(http(
        "302 Found",
        "Location: https://auth.example.lan/outpost.goauthentik.io/start?rd=x\r\n",
        b"",
    )));
    let err = uptime_kuma::fetch(&client, &source, &key()).unwrap_err();
    let area = uptime_kuma::area_from_error(&err);
    assert!(area.summary.contains("SSO"), "{}", area.summary);
    assert!(
        area.details[0].contains("https://auth.example.lan") && !area.details[0].contains("rd=x"),
        "{:?}",
        area.details
    );
    assert_eq!(
        server.requests.lock().unwrap().len(),
        1,
        "redirect followed"
    );
}

#[test]
fn garbage_and_login_pages_read_as_unknown_never_healthy() {
    for raw in [
        http("500 Internal Server Error", "", b"boom"),
        http("200 OK", "", b"<html><body>Sign in</body></html>"),
        http("200 OK", "", &[0xff, 0xfe, 0x00]),
        http("200 OK", "", b"monitor_status{monitor_name=\"v1\"} 1\n"),
    ] {
        let (_server, source, client) = setup(respond(raw));
        let err = uptime_kuma::fetch(&client, &source, &key()).unwrap_err();
        assert_eq!(uptime_kuma::area_from_error(&err).health, Health::Unknown);
    }
}

#[test]
fn unreachable_kuma_reads_as_unreachable() {
    let (_server, source, client) = setup(Behave::StallHandshake(Duration::from_secs(5)));
    let err = uptime_kuma::fetch(&client, &source, &key()).unwrap_err();
    assert_eq!(uptime_kuma::area_from_error(&err).summary, "unreachable");
}
