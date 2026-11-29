//! Hostile-server tests for `core::net` (docs/network-security.md section 8).
//!
//! Each test starts a real TLS server on 127.0.0.1 with certificates
//! generated on the fly, then checks the client against what a malicious or
//! broken server might do.

mod common;

use std::time::{Duration, Instant};

use common::{
    Behave, Server, Status, ca_signed, fast_limits, http, ok_json, self_signed, serve, url,
};
use pocketops_core::net::tls::{Trust, cert_sha256, fingerprint};
use pocketops_core::net::{Client, Limits, NetError, SecretHeader};
use secrecy::SecretString;
use url::Url;

// ---------------------------------------------------------------------------
// Trust
// ---------------------------------------------------------------------------

#[test]
fn ca_file_trust_parses_json_and_sends_the_secret_header() {
    let pki = ca_signed(&["127.0.0.1"]);
    let server = serve(
        pki.leaf_der,
        pki.leaf_key,
        ok_json(r#"{"up":4,"name":"pve"}"#),
    );

    // Exercise the real config path, including reading the PEM file.
    let dir = std::env::temp_dir().join(format!("pocketops-net-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();
    let tls = pocketops_core::config::Tls {
        ca_file: Some(ca_path),
        pin_sha256: None,
    };
    let client = Client::new(&tls, fast_limits()).unwrap();

    let token = SecretString::from("pocketops@pve!ro=s3cret".to_owned());
    let got: Status = client
        .get_json(
            &url(&server, "/api2/json/version?x=1"),
            Some(SecretHeader::new("Authorization", "PVEAPIToken=", &token)),
        )
        .unwrap();
    assert_eq!(
        got,
        Status {
            up: 4,
            name: "pve".into()
        }
    );

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let head = requests[0].to_ascii_lowercase();
    assert!(head.starts_with("get /api2/json/version?x=1 "), "{head}");
    assert!(head.contains("authorization: pveapitoken=pocketops@pve!ro=s3cret"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn default_trust_rejects_a_private_ca() {
    let pki = ca_signed(&["127.0.0.1"]);
    let server = serve(pki.leaf_der, pki.leaf_key, ok_json("{}"));
    let client = Client::with_trust(&Trust::WebPki, fast_limits()).unwrap();
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(
        matches!(&err, NetError::Tls { reason, .. } if reason.contains("not trusted")),
        "got {err:?}"
    );
}

#[test]
fn certificate_for_another_name_is_rejected() {
    let pki = ca_signed(&["pve.example.lan"]);
    let server = serve(pki.leaf_der, pki.leaf_key, ok_json("{}"));
    let client = Client::with_trust(&Trust::CaFile(vec![pki.ca_der]), fast_limits()).unwrap();
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(
        matches!(&err, NetError::Tls { reason, .. } if reason.contains("host name")),
        "got {err:?}"
    );
}

#[test]
fn matching_pin_accepts_a_self_signed_server() {
    let (cert, key) = self_signed();
    let pin = cert_sha256(cert.as_ref());
    let server = serve(cert, key, ok_json(r#"{"up":1,"name":"kuma"}"#));
    let client = Client::with_trust(&Trust::Pin(pin), fast_limits()).unwrap();
    let got: Status = client.get_json(&url(&server, "/"), None).unwrap();
    assert_eq!(got.name, "kuma");
}

#[test]
fn pin_mismatch_is_refused_and_reports_both_fingerprints() {
    let (cert, key) = self_signed();
    let actual = cert_sha256(cert.as_ref());
    let server = serve(cert, key, ok_json("{}"));
    let wrong = [0x11u8; 32];
    let client = Client::with_trust(&Trust::Pin(wrong), fast_limits()).unwrap();
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert_eq!(
        err,
        NetError::PinMismatch {
            host: "127.0.0.1".into(),
            expected: fingerprint(&wrong),
            actual: fingerprint(&actual),
        }
    );
    assert!(
        server.requests.lock().unwrap().is_empty(),
        "no request may be sent"
    );
}

#[test]
fn self_signed_without_pin_is_refused() {
    let (cert, key) = self_signed();
    let server = serve(cert, key, ok_json("{}"));
    let client = Client::with_trust(&Trust::WebPki, fast_limits()).unwrap();
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(matches!(err, NetError::Tls { .. }), "got {err:?}");
}

// ---------------------------------------------------------------------------
// Hostile responses
// ---------------------------------------------------------------------------

fn pinned_server(behave: Behave) -> (Server, Client) {
    let (cert, key) = self_signed();
    let pin = cert_sha256(cert.as_ref());
    let server = serve(cert, key, behave);
    let client = Client::with_trust(
        &Trust::Pin(pin),
        Limits {
            max_body: 1024,
            ..fast_limits()
        },
    )
    .unwrap();
    (server, client)
}

#[test]
fn oversized_body_is_refused_not_truncated() {
    let big = format!(r#"{{"up":1,"name":"{}"}}"#, "x".repeat(8 * 1024));
    let (server, client) = pinned_server(ok_json(&big));
    let err = client
        .get_json::<Status>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(matches!(err, NetError::TooLarge { .. }), "got {err:?}");
}

#[test]
fn oversized_headers_are_refused() {
    let huge = format!("X-Junk: {}\r\n", "a".repeat(32 * 1024));
    let (server, client) = pinned_server(Behave::Respond {
        delay: Duration::ZERO,
        raw: http("200 OK", &huge, b"{}"),
    });
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(matches!(err, NetError::TooLarge { .. }), "got {err:?}");
}

#[test]
fn slow_response_times_out() {
    let (server, client) = pinned_server(Behave::Respond {
        delay: Duration::from_secs(4),
        raw: http("200 OK", "", b"{}"),
    });
    let started = Instant::now();
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(matches!(err, NetError::Timeout { .. }), "got {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "took {:?}",
        started.elapsed()
    );
}

#[test]
fn stalled_handshake_times_out() {
    let (cert, key) = self_signed();
    let pin = cert_sha256(cert.as_ref());
    let server = serve(cert, key, Behave::StallHandshake(Duration::from_secs(6)));
    let client = Client::with_trust(&Trust::Pin(pin), fast_limits()).unwrap();
    let started = Instant::now();
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(matches!(err, NetError::Timeout { .. }), "got {err:?}");
    // Bounded: connect (1 s) + total (2 s) at most.
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "took {:?}",
        started.elapsed()
    );
}

#[test]
fn redirects_are_not_followed_and_credentials_are_not_forwarded() {
    let (server, client) = pinned_server(Behave::Respond {
        delay: Duration::ZERO,
        raw: http(
            "302 Found",
            "Location: https://evil.example/steal?t=1\r\n",
            b"",
        ),
    });
    let token = SecretString::from("tok".to_owned());
    let err = client
        .get_json::<serde_json::Value>(
            &url(&server, "/"),
            Some(SecretHeader::new("Authorization", "Bearer ", &token)),
        )
        .unwrap_err();
    assert_eq!(
        err,
        NetError::Redirect {
            host: "127.0.0.1".into(),
            to: "https://evil.example".into(),
        }
    );
    assert_eq!(
        server.requests.lock().unwrap().len(),
        1,
        "redirect must not be followed"
    );
}

#[test]
fn error_statuses_are_reported_without_the_body() {
    let (server, client) = pinned_server(Behave::Respond {
        delay: Duration::ZERO,
        raw: http(
            "500 Internal Server Error",
            "",
            b"stack trace with SECRETBODY",
        ),
    });
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(
        matches!(err, NetError::Status { status: 500, .. }),
        "got {err:?}"
    );
    assert!(!err.to_string().contains("SECRETBODY"));
}

#[test]
fn malformed_json_is_a_parse_error_that_never_echoes_content() {
    let (server, client) = pinned_server(ok_json(r#"{"up":"SECRETBODY","name":1}"#));
    let err = client
        .get_json::<Status>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(matches!(err, NetError::Parse { .. }), "got {err:?}");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("SECRETBODY"), "{shown}");
}

#[test]
fn deeply_nested_json_is_rejected_without_overflowing_the_stack() {
    let body = "[".repeat(1000);
    let (server, client) = pinned_server(ok_json(&body));
    let err = client
        .get_json::<serde_json::Value>(&url(&server, "/"), None)
        .unwrap_err();
    assert!(matches!(err, NetError::Parse { .. }), "got {err:?}");
}

#[test]
fn plain_http_is_refused_before_connecting() {
    let client = Client::with_trust(&Trust::WebPki, fast_limits()).unwrap();
    let err = client
        .get_json::<serde_json::Value>(&Url::parse("http://127.0.0.1:9/").unwrap(), None)
        .unwrap_err();
    assert_eq!(err, NetError::InsecureUrl);
}

#[test]
fn body_limit_above_the_ceiling_is_refused() {
    let err = Client::with_trust(
        &Trust::WebPki,
        Limits {
            max_body: 64 * 1024 * 1024,
            ..Limits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, NetError::Config(_)));
}

// ---------------------------------------------------------------------------
// Text responses and Basic auth (Uptime Kuma /metrics)
// ---------------------------------------------------------------------------

#[test]
fn get_text_returns_the_body_and_sends_basic_auth() {
    let (server, client) = pinned_server(Behave::Respond {
        delay: Duration::ZERO,
        raw: http("200 OK", "", b"monitor_status{monitor_id=\"1\"} 1\n"),
    });
    let key = SecretString::from("uk1_secret".to_owned());
    let body = client
        .get_text(
            &url(&server, "/metrics"),
            Some(SecretHeader::basic("", &key)),
        )
        .unwrap();
    assert_eq!(body, "monitor_status{monitor_id=\"1\"} 1\n");
    let requests = server.requests.lock().unwrap();
    let head = requests[0].to_ascii_lowercase();
    // base64(":uk1_secret")
    assert!(
        head.contains("authorization: basic onvrmv9zzwnyzxq="),
        "{head}"
    );
}

#[test]
fn get_text_refuses_a_body_that_is_not_utf8() {
    let (server, client) = pinned_server(Behave::Respond {
        delay: Duration::ZERO,
        raw: http("200 OK", "", &[0x66, 0x6f, 0xff, 0xfe]),
    });
    let err = client.get_text(&url(&server, "/"), None).unwrap_err();
    assert!(matches!(err, NetError::NotText { .. }), "got {err:?}");
}

#[test]
fn get_text_keeps_the_size_limit() {
    let (server, client) = pinned_server(ok_json(&"x".repeat(8 * 1024)));
    let err = client.get_text(&url(&server, "/"), None).unwrap_err();
    assert!(matches!(err, NetError::TooLarge { .. }), "got {err:?}");
}

// ---------------------------------------------------------------------------
// Proxy environment (needs its own process: env vars are process-wide and
// setting them is `unsafe` in Rust 2024, which this workspace forbids)
// ---------------------------------------------------------------------------

#[test]
fn proxy_environment_variables_are_ignored() {
    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "proxy_env_child",
            "--test-threads=1",
        ])
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "run by proxy_environment_variables_are_ignored with proxy variables set"]
fn proxy_env_child() {
    assert!(
        std::env::var_os("HTTPS_PROXY").is_some(),
        "proxy env must be set"
    );
    let (server, client) = pinned_server(ok_json(r#"{"up":2,"name":"direct"}"#));
    // If the proxy variable were honoured this would fail (nothing on :9).
    let got: Status = client.get_json(&url(&server, "/"), None).unwrap();
    assert_eq!(got.name, "direct");
}
