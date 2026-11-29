//! Shared test helpers: certificates generated on the fly and a scriptable
//! local TLS server for hostile-server tests.
#![allow(dead_code)] // each test binary uses a different subset

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use pocketops_core::net::Limits;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use url::Url;

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

pub struct Pki {
    pub ca_der: CertificateDer<'static>,
    pub ca_pem: String,
    pub leaf_der: CertificateDer<'static>,
    pub leaf_key: PrivateKeyDer<'static>,
}

/// A private CA and a leaf for `names`, signed by it.
pub fn ca_signed(names: &[&str]) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params =
        CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>()).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    Pki {
        ca_der: ca.der().clone(),
        ca_pem: ca.pem(),
        leaf_der: leaf.der().clone(),
        leaf_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

/// A self-signed leaf for 127.0.0.1 (what pinning is for).
pub fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

// ---------------------------------------------------------------------------
// Test server
// ---------------------------------------------------------------------------

pub enum Behave {
    /// Complete TLS, read the request, wait, then write these raw bytes.
    Respond { delay: Duration, raw: Vec<u8> },
    /// Like `Respond`, but by request path: the first entry whose prefix
    /// matches the request target; 404 otherwise.
    ByPath(Vec<(&'static str, Vec<u8>)>),
    /// Accept TCP and never start TLS.
    StallHandshake(Duration),
}

pub struct Server {
    pub port: u16,
    pub requests: Arc<Mutex<Vec<String>>>,
}

pub fn serve(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>, behave: Behave) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );
    thread::spawn(move || {
        // Serve up to two connections, so a client that wrongly follows a
        // redirect or retries would be recorded.
        for _ in 0..4 {
            let Ok((tcp, _)) = listener.accept() else {
                return;
            };
            match &behave {
                Behave::StallHandshake(d) => {
                    thread::sleep(*d);
                    drop(tcp);
                }
                Behave::Respond { .. } | Behave::ByPath(_) => {
                    let conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    // Read the request head; a client that rejects our
                    // certificate makes this fail, which is fine.
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    if buf.is_empty() {
                        continue;
                    }
                    let request = String::from_utf8_lossy(&buf).into_owned();
                    let target = request.split_whitespace().nth(1).unwrap_or("").to_owned();
                    seen.lock().unwrap().push(request);
                    let not_found = http("404 Not Found", "", b"{}");
                    let raw = match &behave {
                        Behave::Respond { delay, raw } => {
                            thread::sleep(*delay);
                            raw
                        }
                        Behave::ByPath(routes) => routes
                            .iter()
                            .find(|(prefix, _)| target.starts_with(prefix))
                            .map_or(&not_found, |(_, raw)| raw),
                        Behave::StallHandshake(_) => unreachable!("handled above"),
                    };
                    let _ = tls.write_all(raw);
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            }
        }
    });
    Server { port, requests }
}

pub fn http(status: &str, extra_headers: &str, body: &[u8]) -> Vec<u8> {
    let mut raw = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body);
    raw
}

pub fn ok_json(body: &str) -> Behave {
    Behave::Respond {
        delay: Duration::ZERO,
        raw: http("200 OK", "", body.as_bytes()),
    }
}

pub fn url(server: &Server, path: &str) -> Url {
    Url::parse(&format!("https://127.0.0.1:{}{path}", server.port)).unwrap()
}

#[derive(Debug, Deserialize, PartialEq)]
pub struct Status {
    pub up: u32,
    pub name: String,
}

pub fn fast_limits() -> Limits {
    Limits {
        connect: Duration::from_secs(1),
        total: Duration::from_secs(2),
        ..Limits::default()
    }
}
