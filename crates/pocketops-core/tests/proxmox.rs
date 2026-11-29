//! End-to-end tests for the Proxmox adapter against a local TLS server that
//! plays Proxmox: the exact request it sends, the auth header format, and how
//! each failure reaches the screen.

mod common;

use std::time::Duration;

use common::{Behave, http, ok_json, self_signed, serve};
use pocketops_core::adapters::proxmox::{self, RESOURCES_PATH};
use pocketops_core::config::{ProxmoxSource, SecretRef, Tls};
use pocketops_core::model::Health;
use pocketops_core::net::tls::{cert_sha256, fingerprint};
use pocketops_core::net::{Client, Limits};
use secrecy::SecretString;
use url::Url;

const FIXTURE: &str = include_str!("fixtures/proxmox/cluster-resources.json");

/// A Proxmox source pinned to a fresh self-signed server running `behave`.
fn setup(behave: Behave) -> (common::Server, ProxmoxSource, Client) {
    let (cert, key) = self_signed();
    let pin = fingerprint(&cert_sha256(cert.as_ref()));
    let server = serve(cert, key, behave);
    let source = ProxmoxSource {
        url: Url::parse(&format!("https://127.0.0.1:{}", server.port)).unwrap(),
        token_id: "pocketops@pve!ro".into(),
        token_secret: SecretRef {
            secret: "pve".into(),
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
            ..Limits::default()
        },
    )
    .unwrap();
    (server, source, client)
}

fn secret() -> SecretString {
    SecretString::from("8f1c2e3d-token-uuid".to_owned())
}

#[test]
fn fetch_sends_one_get_with_the_pve_token_header_and_maps_the_response() {
    let (server, source, client) = setup(ok_json(FIXTURE));
    let status = proxmox::fetch(&client, &source, &secret()).unwrap();
    assert_eq!(status.nodes.len(), 4);
    assert_eq!(status.area().metric, "3/4");

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let head = &requests[0];
    assert!(
        head.starts_with(&format!("GET {RESOURCES_PATH} HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(
        head.contains("authorization: PVEAPIToken=pocketops@pve!ro=8f1c2e3d-token-uuid\r\n")
            || head.contains("Authorization: PVEAPIToken=pocketops@pve!ro=8f1c2e3d-token-uuid\r\n"),
        "{head}"
    );
}

#[test]
fn rejected_token_reads_as_auth_failed() {
    let (_server, source, client) = setup(Behave::Respond {
        delay: Duration::ZERO,
        raw: http(
            "401 authentication failure",
            "",
            br#"{"data":null,"message":"token secret leaked here?"}"#,
        ),
    });
    let err = proxmox::fetch(&client, &source, &secret()).unwrap_err();
    let area = proxmox::area_from_error(&err);
    assert_eq!(area.health, Health::Unknown);
    assert!(area.summary.starts_with("auth failed"), "{}", area.summary);
    let shown = format!("{} {:?}", area.summary, area.details);
    assert!(!shown.contains("leaked"), "{shown}");
}

#[test]
fn server_error_and_garbage_read_as_unknown_never_healthy() {
    for raw in [
        http("500 Internal Server Error", "", b"boom"),
        http("200 OK", "", br#"{"data":"not a list"}"#),
        http("200 OK", "", b"<html>login page</html>"),
    ] {
        let (_server, source, client) = setup(Behave::Respond {
            delay: Duration::ZERO,
            raw,
        });
        let err = proxmox::fetch(&client, &source, &secret()).unwrap_err();
        assert_eq!(proxmox::area_from_error(&err).health, Health::Unknown);
    }
}

#[test]
fn unreachable_proxmox_reads_as_unreachable() {
    let (_server, source, client) = setup(Behave::StallHandshake(Duration::from_secs(5)));
    let err = proxmox::fetch(&client, &source, &secret()).unwrap_err();
    assert_eq!(proxmox::area_from_error(&err).summary, "unreachable");
}
