//! The one network client every adapter uses (docs/network-security.md).
//!
//! It is read-only by type: the only request methods are [`Client::get_json`]
//! and [`Client::get_text`], both GET.
//! There is no way to send a POST, PUT, PATCH or DELETE through it. Every
//! rule (HTTPS only, verified TLS, timeouts, size limits, no redirects, no
//! proxy from the environment, safe errors) is enforced here once.

pub mod tls;

use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{Connector, TcpConnector};
use url::Url;
use zeroize::Zeroizing;

use self::tls::{MismatchSlot, TlsConnector, Trust};

/// Request limits (docs/network-security.md section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// TCP + TLS connect timeout.
    pub connect: Duration,
    /// Whole request, including reading the body.
    pub total: Duration,
    /// Largest response body accepted, in bytes.
    pub max_body: u64,
    /// Largest response header block accepted, in bytes.
    pub max_header: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            total: Duration::from_secs(10),
            max_body: 1024 * 1024,
            max_header: 16 * 1024,
        }
    }
}

/// Hard ceiling on any adapter's body limit.
pub const MAX_BODY_CEILING: u64 = 4 * 1024 * 1024;

/// A header whose value contains a secret, built only at send time and
/// wiped after the request. Construct with [`SecretHeader::new`] or
/// [`SecretHeader::basic`].
#[derive(Clone, Copy)]
pub struct SecretHeader<'a> {
    name: &'static str,
    scheme: Scheme<'a>,
    secret: &'a SecretString,
}

#[derive(Clone, Copy)]
enum Scheme<'a> {
    /// `prefix` followed by the secret as-is.
    Raw { prefix: &'a str },
    /// `Basic base64(user:secret)` (RFC 7617).
    Basic { user: &'a str },
}

impl<'a> SecretHeader<'a> {
    /// `name: prefix + secret`, for example `Authorization: Bearer <token>`.
    /// `prefix` is not secret, but it is part of a header, so callers must
    /// only pass validated values.
    #[must_use]
    pub const fn new(name: &'static str, prefix: &'a str, secret: &'a SecretString) -> Self {
        Self {
            name,
            scheme: Scheme::Raw { prefix },
            secret,
        }
    }

    /// `Authorization: Basic base64(user:secret)`. Uptime Kuma API keys use
    /// an empty `user`.
    #[must_use]
    pub const fn basic(user: &'a str, secret: &'a SecretString) -> Self {
        Self {
            name: "Authorization",
            scheme: Scheme::Basic { user },
            secret,
        }
    }

    /// The header value, in memory that is wiped when dropped. Every buffer
    /// is sized up front so no reallocation leaves a copy behind.
    fn value(&self) -> Result<Zeroizing<String>, NetError> {
        use base64::Engine as _;
        let secret = self.secret.expose_secret();
        match self.scheme {
            Scheme::Raw { prefix } => {
                let mut v = Zeroizing::new(String::with_capacity(prefix.len() + secret.len()));
                v.push_str(prefix);
                v.push_str(secret);
                Ok(v)
            }
            Scheme::Basic { user } => {
                // RFC 7617: the user-id cannot contain a colon.
                if user.contains(':') || user.chars().any(char::is_control) {
                    return Err(NetError::Config(
                        "basic auth user name contains ':' or a control character".into(),
                    ));
                }
                let mut plain = Zeroizing::new(Vec::with_capacity(user.len() + 1 + secret.len()));
                plain.extend_from_slice(user.as_bytes());
                plain.push(b':');
                plain.extend_from_slice(secret.as_bytes());
                let encoded_len = base64::encoded_len(plain.len(), true)
                    .ok_or_else(|| NetError::Config("credential too long".into()))?;
                let mut v = Zeroizing::new(String::with_capacity("Basic ".len() + encoded_len));
                v.push_str("Basic ");
                base64::engine::general_purpose::STANDARD.encode_string(plain.as_slice(), &mut v);
                Ok(v)
            }
        }
    }
}

impl std::fmt::Debug for SecretHeader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretHeader")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Network errors. Messages are safe to show: they never contain response
/// bodies, headers, query strings or credentials.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum NetError {
    /// The source's network settings are unusable.
    #[error("{0}")]
    Config(String),
    /// The URL is not https (also caught by config validation).
    #[error("refusing to connect: only https URLs are allowed")]
    InsecureUrl,
    /// Could not resolve or connect.
    #[error("cannot connect to {host}")]
    Connect {
        /// Host only.
        host: String,
    },
    /// A timeout elapsed.
    #[error("{host} did not respond in time")]
    Timeout {
        /// Host only.
        host: String,
    },
    /// TLS failed (untrusted certificate, wrong name, handshake error).
    #[error("TLS with {host} failed: {reason}")]
    Tls {
        /// Host only.
        host: String,
        /// Short, fixed reason.
        reason: String,
    },
    /// The certificate does not match the configured pin.
    #[error(
        "certificate for {host} does not match tls.pin_sha256 (expected {expected}, got {actual}); re-pin only if you expected the change"
    )]
    PinMismatch {
        /// Host only.
        host: String,
        /// Configured pin.
        expected: String,
        /// Fingerprint the server presented.
        actual: String,
    },
    /// The server redirected; redirects are never followed.
    #[error("{host} redirected to {to}; redirects are not followed, fix the URL")]
    Redirect {
        /// Host only.
        host: String,
        /// Target scheme and host only (no path or query).
        to: String,
    },
    /// Non-success HTTP status.
    #[error("{host} answered HTTP {status}")]
    Status {
        /// Host only.
        host: String,
        /// Status code.
        status: u16,
    },
    /// Response larger than the limit.
    #[error("response from {host} is larger than allowed")]
    TooLarge {
        /// Host only.
        host: String,
    },
    /// Response is not the expected JSON.
    #[error("unexpected response from {host} (line {line}, column {column})")]
    Parse {
        /// Host only.
        host: String,
        /// Line of the error.
        line: usize,
        /// Column of the error.
        column: usize,
    },
    /// The body is not UTF-8 text.
    #[error("response from {host} is not text")]
    NotText {
        /// Host only.
        host: String,
    },
    /// Any other protocol failure.
    #[error("request to {host} failed")]
    Other {
        /// Host only.
        host: String,
    },
}

/// A read-only HTTPS client for one source.
pub struct Client {
    agent: ureq::Agent,
    limits: Limits,
    pin: Option<[u8; 32]>,
    mismatch: MismatchSlot,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client for one source's TLS settings.
    ///
    /// # Errors
    /// [`NetError::Config`] if the TLS settings are unusable or the body
    /// limit exceeds [`MAX_BODY_CEILING`].
    pub fn new(tls: &crate::config::Tls, limits: Limits) -> Result<Self, NetError> {
        Self::with_trust(&Trust::from_config(tls)?, limits)
    }

    /// A client with an explicit trust choice.
    ///
    /// # Errors
    /// As [`Client::new`].
    pub fn with_trust(trust: &Trust, limits: Limits) -> Result<Self, NetError> {
        if limits.max_body > MAX_BODY_CEILING {
            return Err(NetError::Config("response size limit above 4 MiB".into()));
        }
        let mismatch = MismatchSlot::default();
        let tls_config = tls::client_config(trust, &mismatch)?;

        let config = ureq::Agent::config_builder()
            // We map statuses ourselves (and never follow redirects).
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .https_only(true)
            // ureq reads HTTP(S)_PROXY from the environment by default; a
            // hostile environment must not be able to reroute traffic.
            .proxy(None)
            .timeout_connect(Some(limits.connect))
            .timeout_global(Some(limits.total))
            .max_response_header_size(limits.max_header)
            .user_agent(concat!("pocketops/", env!("CARGO_PKG_VERSION")))
            .build();
        let connector = TcpConnector::default().chain(TlsConnector::new(tls_config));
        let agent = ureq::Agent::with_parts(config, connector, DefaultResolver::default());

        Ok(Self {
            agent,
            limits,
            pin: match trust {
                Trust::Pin(p) => Some(*p),
                _ => None,
            },
            mismatch,
        })
    }

    /// GET `url` and parse the JSON body into `T`.
    ///
    /// # Errors
    /// Any [`NetError`]; see the type for what each means.
    pub fn get_json<T: DeserializeOwned>(
        &self,
        url: &Url,
        auth: Option<SecretHeader<'_>>,
    ) -> Result<T, NetError> {
        let (host, body) = self.get_body(url, auth)?;
        serde_json::from_slice(&body).map_err(|e| NetError::Parse {
            host,
            line: e.line(),
            column: e.column(),
        })
    }

    /// GET `url` and return the body as UTF-8 text (for example Prometheus
    /// text exposition). Same limits and rules as [`Client::get_json`].
    ///
    /// # Errors
    /// Any [`NetError`]; [`NetError::NotText`] if the body is not UTF-8.
    pub fn get_text(&self, url: &Url, auth: Option<SecretHeader<'_>>) -> Result<String, NetError> {
        let (host, body) = self.get_body(url, auth)?;
        String::from_utf8(body).map_err(|_| NetError::NotText { host })
    }

    /// The one request path: GET with an optional secret header, status and
    /// redirect handling, and the body read under the size limit.
    fn get_body(
        &self,
        url: &Url,
        auth: Option<SecretHeader<'_>>,
    ) -> Result<(String, Vec<u8>), NetError> {
        if url.scheme() != "https" {
            return Err(NetError::InsecureUrl);
        }
        let host = url.host_str().unwrap_or("?").to_owned();

        let mut request = self.agent.get(url.as_str());
        // Built only here, from the SecretString, and wiped after the call.
        let header_value: Option<Zeroizing<String>> = auth.map(|h| h.value()).transpose()?;
        if let (Some(h), Some(v)) = (auth, header_value.as_ref()) {
            request = request.header(h.name, v.as_str());
        }

        let mut response = request.call().map_err(|e| self.map_error(&e, &host))?;
        drop(header_value);

        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            let to = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .and_then(|l| url.join(l).ok())
                .map_or_else(
                    || "an unknown location".to_owned(),
                    |u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or("?")),
                );
            return Err(NetError::Redirect { host, to });
        }
        if !(200..300).contains(&status) {
            return Err(NetError::Status { host, status });
        }

        let body = response
            .body_mut()
            .with_config()
            .limit(self.limits.max_body)
            .read_to_vec()
            .map_err(|e| match e {
                ureq::Error::BodyExceedsLimit(_) => NetError::TooLarge { host: host.clone() },
                other => self.map_error(&other, &host),
            })?;
        Ok((host, body))
    }

    /// Map ureq errors to safe [`NetError`]s.
    fn map_error(&self, e: &ureq::Error, host: &str) -> NetError {
        let host = host.to_owned();
        // A pin mismatch surfaces as a TLS I/O error; the verifier recorded
        // the actual fingerprint.
        if let (Some(expected), Some(actual)) = (
            self.pin,
            self.mismatch.lock().ok().and_then(|mut s| s.take()),
        ) {
            return NetError::PinMismatch {
                host,
                expected: tls::fingerprint(&expected),
                actual: tls::fingerprint(&actual),
            };
        }
        match e {
            ureq::Error::Timeout(_) => NetError::Timeout { host },
            ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => NetError::Connect { host },
            ureq::Error::RequireHttpsOnly(_) => NetError::InsecureUrl,
            ureq::Error::LargeResponseHeader(_, _) | ureq::Error::BodyExceedsLimit(_) => {
                NetError::TooLarge { host }
            }
            ureq::Error::Tls(reason) => NetError::Tls {
                host,
                reason: (*reason).to_owned(),
            },
            ureq::Error::Io(io) => match io.kind() {
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                    NetError::Timeout { host }
                }
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => {
                    NetError::Connect { host }
                }
                // rustls reports certificate and handshake failures as
                // InvalidData; the detail is fixed text from rustls, never
                // remote content.
                std::io::ErrorKind::InvalidData => NetError::Tls {
                    host,
                    reason: tls_reason(io),
                },
                _ => NetError::Other { host },
            },
            _ => NetError::Other { host },
        }
    }
}

/// A short, fixed description of a rustls failure, from the typed error
/// (never its message text, which can include names the server presented).
fn tls_reason(io: &std::io::Error) -> String {
    use rustls::CertificateError as C;
    let reason = match io.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::InvalidCertificate(cert)) => match cert {
            C::NotValidForName | C::NotValidForNameContext { .. } => {
                "certificate does not match the host name"
            }
            C::Expired | C::ExpiredContext { .. } => "certificate has expired",
            C::NotValidYet | C::NotValidYetContext { .. } => "certificate is not valid yet",
            C::Revoked => "certificate has been revoked",
            _ => "certificate is not trusted (set tls.ca_file or tls.pin_sha256)",
        },
        Some(rustls::Error::AlertReceived(_)) => "server rejected the TLS handshake",
        Some(rustls::Error::PeerIncompatible(_)) => "server does not support a safe TLS version",
        _ => "handshake failed",
    };
    reason.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_encodes_user_colon_secret_per_rfc_7617() {
        // RFC 7617 section 2 example.
        let secret = SecretString::from("open sesame".to_owned());
        let v = SecretHeader::basic("Aladdin", &secret).value().unwrap();
        assert_eq!(v.as_str(), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        // Uptime Kuma: empty user, key as password.
        let key = SecretString::from("uk1_abc".to_owned());
        let v = SecretHeader::basic("", &key).value().unwrap();
        assert_eq!(v.as_str(), "Basic OnVrMV9hYmM=");
    }

    #[test]
    fn basic_auth_rejects_a_colon_or_control_character_in_the_user() {
        let s = SecretString::from("x".to_owned());
        for user in ["a:b", "a\r\nX-Evil: 1"] {
            assert!(matches!(
                SecretHeader::basic(user, &s).value(),
                Err(NetError::Config(_))
            ));
        }
    }

    #[test]
    fn raw_header_is_prefix_then_secret() {
        let s = SecretString::from("tok".to_owned());
        let v = SecretHeader::new("Authorization", "Bearer ", &s)
            .value()
            .unwrap();
        assert_eq!(v.as_str(), "Bearer tok");
    }

    #[test]
    fn debug_never_shows_the_secret() {
        let s = SecretString::from("hunter2".to_owned());
        let shown = format!("{:?}", SecretHeader::basic("", &s));
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}
