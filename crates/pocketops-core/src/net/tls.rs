//! TLS for every pocketops connection (docs/network-security.md section 2).
//!
//! All HTTPS traffic goes through [`TlsConnector`], our own rustls connector
//! plugged into ureq. There is one TLS code path that we control, and ureq's
//! built-in TLS (with its `disable_verification` switch) is not compiled in.
//!
//! Trust is one of:
//! - [`Trust::WebPki`]: Mozilla's root store, bundled (reproducible, no
//!   dependence on the device's CA files);
//! - [`Trust::CaFile`]: roots from a PEM file, for a homelab CA such as
//!   Proxmox's `pve-root-ca.pem`;
//! - [`Trust::Pin`]: exactly one server certificate, identified by the
//!   SHA-256 of its DER encoding, for self-signed hosts. The pin replaces
//!   chain and name validation for that source; handshake signatures are
//!   still verified, so the server must hold the pinned certificate's key.

use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, Transport,
    TransportAdapter,
};

use super::NetError;

/// Largest CA file read (a bundle of a few certificates).
const MAX_CA_FILE: u64 = 1024 * 1024;

/// How a source's server certificate is verified.
#[derive(Clone)]
pub enum Trust {
    /// Mozilla's bundled root store.
    WebPki,
    /// Roots loaded from a PEM file.
    CaFile(Vec<CertificateDer<'static>>),
    /// A single pinned certificate (SHA-256 of its DER encoding).
    Pin([u8; 32]),
}

impl fmt::Debug for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WebPki => f.write_str("WebPki"),
            Self::CaFile(c) => write!(f, "CaFile({} certs)", c.len()),
            Self::Pin(p) => write!(f, "Pin({})", fingerprint(p)),
        }
    }
}

impl Trust {
    /// Build from a source's TLS config. Config validation already checked
    /// the pin format and that at most one of `ca_file`/`pin_sha256` is set.
    ///
    /// # Errors
    /// [`NetError::Config`] if the CA file cannot be read or holds no
    /// certificates, or the pin is malformed.
    pub fn from_config(tls: &crate::config::Tls) -> Result<Self, NetError> {
        match (&tls.ca_file, &tls.pin_sha256) {
            (Some(_), Some(_)) => Err(NetError::Config(
                "set at most one of tls.ca_file and tls.pin_sha256".into(),
            )),
            (Some(path), None) => Ok(Self::CaFile(load_ca_file(path)?)),
            (None, Some(pin)) => parse_pin(pin)
                .map(Self::Pin)
                .ok_or_else(|| NetError::Config("tls.pin_sha256 is not 64 hex digits".into())),
            (None, None) => Ok(Self::WebPki),
        }
    }
}

/// Parse a SHA-256 fingerprint: 64 hex digits, `:` separators optional.
#[must_use]
pub fn parse_pin(s: &str) -> Option<[u8; 32]> {
    let hex: Vec<u8> = s.bytes().filter(|b| *b != b':').collect();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = hex.as_chunks::<2>();
    for (i, [h, l]) in pairs.iter().enumerate() {
        let digit = |b: u8| char::from(b).to_digit(16);
        let hi = digit(*h)?;
        let lo = digit(*l)?;
        out[i] = u8::try_from(hi * 16 + lo).ok()?;
    }
    Some(out)
}

/// Upper-case, colon-separated fingerprint, as `openssl x509 -fingerprint`
/// prints it, so users can compare directly.
#[must_use]
pub fn fingerprint(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// SHA-256 of a certificate's DER encoding.
#[must_use]
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn load_ca_file(path: &Path) -> Result<Vec<CertificateDer<'static>>, NetError> {
    let shown = path.display();
    let meta = std::fs::metadata(path)
        .map_err(|e| NetError::Config(format!("cannot read tls.ca_file {shown}: {e}")))?;
    if meta.len() > MAX_CA_FILE {
        return Err(NetError::Config(format!(
            "tls.ca_file {shown} is larger than 1 MiB"
        )));
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .map_err(|e| NetError::Config(format!("cannot read tls.ca_file {shown}: {e}")))?
        .collect::<Result<_, _>>()
        .map_err(|e| NetError::Config(format!("tls.ca_file {shown} is not valid PEM: {e}")))?;
    if certs.is_empty() {
        return Err(NetError::Config(format!(
            "tls.ca_file {shown} contains no certificates"
        )));
    }
    Ok(certs)
}

/// Where the pin verifier records the fingerprint it actually saw, so a
/// mismatch can be reported with both values.
pub type MismatchSlot = Arc<Mutex<Option<[u8; 32]>>>;

/// Build the rustls client config for a trust choice: TLS 1.2 and 1.3 only,
/// rustls' safe default cipher suites, no client certificate.
///
/// # Errors
/// [`NetError::Config`] if no CA certificate could be added.
pub fn client_config(
    trust: &Trust,
    mismatch: &MismatchSlot,
) -> Result<Arc<ClientConfig>, NetError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| NetError::Config(format!("TLS setup: {e}")))?;

    let config = match trust {
        Trust::WebPki => builder
            .with_root_certificates(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth(),
        Trust::CaFile(certs) => {
            let mut roots = RootCertStore::empty();
            let (added, _ignored) = roots.add_parsable_certificates(certs.iter().cloned());
            if added == 0 {
                return Err(NetError::Config(
                    "tls.ca_file has no usable CA certificates".into(),
                ));
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        // The single sanctioned custom verifier: accepts only the pinned
        // certificate and still verifies handshake signatures. Covered by
        // tests/net.rs (pin match, pin mismatch, self-signed without pin).
        Trust::Pin(pin) => {
            let custom = builder.dangerous(); // nosemgrep: pocketops-no-insecure-tls
            custom
                .with_custom_certificate_verifier(Arc::new(PinVerifier {
                    pin: *pin,
                    provider,
                    mismatch: Arc::clone(mismatch),
                }))
                .with_no_client_auth()
        }
    };
    Ok(Arc::new(config))
}

/// Accepts exactly one certificate: the pinned one. Still verifies the
/// handshake signatures with the provider's algorithms.
#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
    mismatch: MismatchSlot,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = cert_sha256(end_entity.as_ref());
        if actual == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            if let Ok(mut slot) = self.mismatch.lock() {
                *slot = Some(actual);
            }
            Err(rustls::Error::General("certificate pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// ureq connector that wraps the TCP transport in rustls with our config.
/// Adapted from ureq 3.5's `RustlsConnector`, minus its verification-off
/// and platform-verifier branches.
pub struct TlsConnector {
    config: Arc<ClientConfig>,
}

impl TlsConnector {
    /// Connector using a prepared rustls config.
    #[must_use]
    pub const fn new(config: Arc<ClientConfig>) -> Self {
        Self { config }
    }
}

impl fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnector").finish_non_exhaustive()
    }
}

impl<In: Transport> Connector<In> for TlsConnector {
    type Out = Either<In, TlsTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Err(ureq::Error::Tls("no transport to wrap in TLS"));
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }

        let host = details
            .uri
            .host()
            .ok_or(ureq::Error::Tls("URL has no host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let name =
            ServerName::try_from(host).map_err(|_| ureq::Error::Tls("invalid TLS server name"))?;

        let mut conn = ClientConnection::new(Arc::clone(&self.config), name)
            .map_err(|_| ureq::Error::Tls("cannot start TLS session"))?;
        let mut sock = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        // ureq's own connector measures this from `details.now`; only the
        // from-now setter is public. The handshake may therefore run over by
        // at most the TCP connect time (itself capped), but stays bounded;
        // see the slow-handshake test.
        sock.set_timeout(details.timeout);
        conn.complete_io(&mut sock)?;

        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Either::B(TlsTransport {
            buffers,
            stream: StreamOwned { conn, sock },
        })))
    }
}

/// An established TLS connection.
pub struct TlsTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsTransport").finish_non_exhaustive()
    }
}

impl Transport for TlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_parse_with_or_without_colons_and_reject_bad_input() {
        let plain = "ab".repeat(32);
        let colons = vec!["AB"; 32].join(":");
        assert_eq!(parse_pin(&plain), Some([0xab; 32]));
        assert_eq!(parse_pin(&colons), Some([0xab; 32]));
        assert_eq!(parse_pin("ab"), None);
        assert_eq!(parse_pin(&"zz".repeat(32)), None);
        assert_eq!(parse_pin(&"é".repeat(32)), None);
    }

    #[test]
    fn fingerprint_matches_openssl_style() {
        assert_eq!(fingerprint(&[0x0a, 0xff]), "0A:FF");
        assert_eq!(parse_pin(&fingerprint(&[7u8; 32])), Some([7u8; 32]));
    }
}
