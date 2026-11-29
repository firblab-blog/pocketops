//! Connection tests the setup wizard runs before saving: same adapters and
//! client as the normal run, outcomes the user can act on, the presented
//! certificate's fingerprint without sending anything, and a warning for a
//! token that can do more than read.

mod common;

use std::time::Duration;

use common::{Behave, http, ok_json, self_signed, serve};
use pocketops_core::config::Config;
use pocketops_core::net::tls::{cert_sha256, fingerprint};
use pocketops_core::secrets::SecretStore;
use pocketops_core::setup::TestOutcome;
use pocketops_core::setup::probe::{capture_fingerprint, test_source_with};
use secrecy::SecretString;

const RESOURCES: &str = include_str!("fixtures/proxmox/cluster-resources.json");
const KUMA: &str = include_str!("fixtures/kuma/metrics.txt");
const ALERTS: &str = include_str!("fixtures/alertmanager/alerts.json");
const VECTOR: &str = r#"{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"1"]}]}}"#;
const AUDIT_ONLY: &str = r#"{"data":{"/":{"Sys.Audit":1,"VM.Audit":1,"Datastore.Audit":1}}}"#;
const CAN_POWER: &str = r#"{"data":{"/":{"Sys.Audit":1,"VM.Audit":1},"/vms":{"VM.PowerMgmt":1}}}"#;
const TOKEN: &str = "8f1c2e3d-secret-token-value";

fn limits() -> pocketops_core::net::Limits {
    common::fast_limits()
}

fn store(names: &[&str]) -> SecretStore {
    let mut s = SecretStore::new();
    for n in names {
        s.insert(n, SecretString::from(TOKEN.to_owned())).unwrap();
    }
    s
}

/// A server with a self-signed certificate; `pin` decides whether the
/// config pins it.
fn server(behave: Behave) -> (common::Server, String) {
    let (cert, key) = self_signed();
    let fp = fingerprint(&cert_sha256(cert.as_ref()));
    (serve(cert, key, behave), fp)
}

fn tls(pin: Option<&str>) -> String {
    pin.map_or_else(String::new, |p| {
        format!("\n    tls: {{ pin_sha256: \"{p}\" }}")
    })
}

fn proxmox_cfg(port: u16, pin: Option<&str>) -> Config {
    Config::from_yaml(&format!(
        "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://127.0.0.1:{port}\n    token_id: pocketops@pve!ro\n    token_secret: {{ secret: pve }}{}\nscreens: [home]\n",
        tls(pin)
    ))
    .unwrap()
}

fn kuma_cfg(port: u16, pin: &str) -> Config {
    Config::from_yaml(&format!(
        "unlock: pin\nsources:\n  kuma:\n    type: uptime_kuma\n    url: https://127.0.0.1:{port}\n    api_key: {{ secret: kuma }}{}\nscreens: [home]\n",
        tls(Some(pin))
    ))
    .unwrap()
}

fn grafana_cfg(port: u16, pin: &str) -> Config {
    Config::from_yaml(&format!(
        "unlock: pin\nsources:\n  grafana:\n    type: prometheus\n    url: https://127.0.0.1:{port}\n    transport: {{ grafana_proxy: {{ datasource_uid: prometheus }} }}\n    auth: {{ bearer: {{ secret: grafana }} }}{}\n  am:\n    type: alertmanager\n    via: grafana\n    datasource_uid: alertmanager\nscreens: [home]\n",
        tls(Some(pin))
    ))
    .unwrap()
}

fn json(body: &str) -> Vec<u8> {
    http("200 OK", "", body.as_bytes())
}

#[test]
fn ok_returns_a_short_sample_per_kind() {
    let (s, pin) = server(Behave::ByPath(vec![
        ("/api2/json/cluster/resources", json(RESOURCES)),
        ("/api2/json/access/permissions", json(AUDIT_ONLY)),
    ]));
    let out = test_source_with(
        &proxmox_cfg(s.port, Some(&pin)),
        "pve",
        &store(&["pve"]),
        Some(limits()),
    );
    assert!(
        matches!(&out, TestOutcome::Ok { sample, warning: None } if sample.contains("nodes") && sample.contains("guests")),
        "{out:?}"
    );

    let (s, pin) = server(Behave::Respond {
        delay: Duration::ZERO,
        raw: http("200 OK", "", KUMA.as_bytes()),
    });
    let out = test_source_with(
        &kuma_cfg(s.port, &pin),
        "kuma",
        &store(&["kuma"]),
        Some(limits()),
    );
    assert!(
        matches!(&out, TestOutcome::Ok { sample, .. } if sample.ends_with("monitors")),
        "{out:?}"
    );

    let (s, pin) = server(Behave::ByPath(vec![
        ("/api/datasources/proxy/uid/prometheus/", json(VECTOR)),
        ("/api/datasources/proxy/uid/alertmanager/", json(ALERTS)),
        (
            "/api/access-control/user/permissions",
            json(r#"{"datasources:query":[],"dashboards:read":[]}"#),
        ),
    ]));
    let cfg = grafana_cfg(s.port, &pin);
    let out = test_source_with(&cfg, "grafana", &store(&["grafana"]), Some(limits()));
    assert_eq!(
        out,
        TestOutcome::Ok {
            sample: "query ok".into(),
            warning: None
        }
    );
    let out = test_source_with(&cfg, "am", &store(&["grafana"]), Some(limits()));
    assert!(
        matches!(&out, TestOutcome::Ok { sample, .. } if sample.ends_with("firing")),
        "{out:?}"
    );
}

#[test]
fn self_signed_without_pin_is_untrusted_with_the_real_fingerprint() {
    let (s, fp) = server(ok_json(RESOURCES));
    let out = test_source_with(
        &proxmox_cfg(s.port, None),
        "pve",
        &store(&["pve"]),
        Some(limits()),
    );
    assert_eq!(out, TestOutcome::Untrusted { fingerprint: fp });
    assert!(
        s.requests.lock().unwrap().is_empty(),
        "no request, so no token, was sent"
    );
}

#[test]
fn capture_sends_no_request() {
    let (s, fp) = server(ok_json(RESOURCES));
    let url = common::url(&s, "/");
    assert_eq!(capture_fingerprint(&url).unwrap(), fp);
    assert!(s.requests.lock().unwrap().is_empty());
}

#[test]
fn pinned_then_changed_is_pin_changed() {
    let (s, actual) = server(ok_json(RESOURCES));
    let old = "AB".repeat(32);
    let out = test_source_with(
        &proxmox_cfg(s.port, Some(&old)),
        "pve",
        &store(&["pve"]),
        Some(limits()),
    );
    match out {
        TestOutcome::PinChanged { actual: got, .. } => assert_eq!(got, actual),
        other => panic!("{other:?}"),
    }
}

#[test]
fn rejected_not_found_and_timeout() {
    for (status, want) in [
        ("401 Unauthorized", TestOutcome::Rejected),
        ("403 Forbidden", TestOutcome::Rejected),
        ("404 Not Found", TestOutcome::NotFound),
    ] {
        let (s, pin) = server(Behave::Respond {
            delay: Duration::ZERO,
            raw: http(status, "", b"{}"),
        });
        let out = test_source_with(
            &proxmox_cfg(s.port, Some(&pin)),
            "pve",
            &store(&["pve"]),
            Some(limits()),
        );
        assert_eq!(out, want, "{status}");
    }
    let (s, pin) = server(Behave::StallHandshake(Duration::from_secs(4)));
    let out = test_source_with(
        &proxmox_cfg(s.port, Some(&pin)),
        "pve",
        &store(&["pve"]),
        Some(limits()),
    );
    assert_eq!(out, TestOutcome::Timeout);
}

#[test]
fn proxmox_token_with_more_than_audit_gets_a_warning() {
    let (s, pin) = server(Behave::ByPath(vec![
        ("/api2/json/cluster/resources", json(RESOURCES)),
        ("/api2/json/access/permissions", json(CAN_POWER)),
    ]));
    let out = test_source_with(
        &proxmox_cfg(s.port, Some(&pin)),
        "pve",
        &store(&["pve"]),
        Some(limits()),
    );
    match out {
        TestOutcome::Ok {
            warning: Some(w), ..
        } => {
            assert!(w.contains("PVEAuditor"), "{w}");
            assert!(w.contains("VM.PowerMgmt"), "{w}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_privilege_that_does_not_propagate_still_warns() {
    // /access/permissions maps each privilege to its propagate flag: 0 is
    // still granted.
    let (s, pin) = server(Behave::ByPath(vec![
        ("/api2/json/cluster/resources", json(RESOURCES)),
        (
            "/api2/json/access/permissions",
            json(r#"{"data":{"/":{"Sys.Audit":1},"/vms/100":{"VM.PowerMgmt":0}}}"#),
        ),
    ]));
    let out = test_source_with(
        &proxmox_cfg(s.port, Some(&pin)),
        "pve",
        &store(&["pve"]),
        Some(limits()),
    );
    assert!(
        matches!(&out, TestOutcome::Ok { warning: Some(w), .. } if w.contains("VM.PowerMgmt")),
        "{out:?}"
    );
}

#[test]
fn grafana_proxy_with_write_permissions_gets_a_warning() {
    let (s, pin) = server(Behave::ByPath(vec![
        ("/api/datasources/proxy/uid/prometheus/", json(VECTOR)),
        (
            "/api/access-control/user/permissions",
            json(r#"{"datasources:query":[],"dashboards:write":[],"users:create":[]}"#),
        ),
    ]));
    let out = test_source_with(
        &grafana_cfg(s.port, &pin),
        "grafana",
        &store(&["grafana"]),
        Some(limits()),
    );
    match out {
        TestOutcome::Ok {
            warning: Some(w), ..
        } => assert!(w.contains("Viewer"), "{w}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_permission_check_that_is_refused_is_skipped() {
    let (s, pin) = server(Behave::ByPath(vec![
        ("/api2/json/cluster/resources", json(RESOURCES)),
        (
            "/api2/json/access/permissions",
            http("403 Forbidden", "", b"{}"),
        ),
    ]));
    let out = test_source_with(
        &proxmox_cfg(s.port, Some(&pin)),
        "pve",
        &store(&["pve"]),
        Some(limits()),
    );
    assert!(
        matches!(out, TestOutcome::Ok { warning: None, .. }),
        "{out:?}"
    );
}

#[test]
fn outcome_strings_never_contain_the_secret() {
    let (s, pin) = server(Behave::Respond {
        delay: Duration::ZERO,
        raw: http("500 Internal Server Error", "", TOKEN.as_bytes()),
    });
    let out = test_source_with(
        &proxmox_cfg(s.port, Some(&pin)),
        "pve",
        &store(&["pve"]),
        Some(limits()),
    );
    assert!(!format!("{out:?}").contains(TOKEN), "{out:?}");
    // And the request carried it only in the Authorization header.
    let reqs = s.requests.lock().unwrap();
    assert!(
        reqs[0]
            .lines()
            .filter(|l| l.contains(TOKEN))
            .all(|l| l.starts_with("Authorization:") || l.starts_with("authorization:"))
    );
}
