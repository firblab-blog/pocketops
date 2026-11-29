//! The setup wizard's logic, shared by the device screens and
//! `pocketops setup` over SSH (`docs/superpowers/specs/2026-11-18-setup-wizard-design.md`).
//!
//! Nothing here draws or reads keys. Secret values only ever travel as
//! [`secrecy::SecretString`] and never appear in errors.

pub mod draft;
pub mod persist;
pub mod probe;
pub mod wizard;

use crate::secrets::SecretsError;

/// What a connection test found (produced by `probe::test_source`). The
/// strings are safe to show: they never contain a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestOutcome {
    /// Connected and read data, e.g. "3 nodes, 41 guests". `warning` is set
    /// when the token can do more than read.
    Ok {
        /// Short summary of what was read.
        sample: String,
        /// Shown in red, e.g. an over-privileged token.
        warning: Option<String>,
    },
    /// The certificate didn't verify; this is the one it presented.
    Untrusted {
        /// SHA-256, upper-case and colon-separated.
        fingerprint: String,
    },
    /// The pinned certificate was replaced.
    PinChanged {
        /// Configured pin.
        expected: String,
        /// Presented now.
        actual: String,
    },
    /// HTTP 401/403: the token was refused.
    Rejected,
    /// HTTP 404: wrong URL or datasource UID.
    NotFound,
    /// DNS or TCP failure (safe message).
    Unreachable(String),
    /// No answer in time.
    Timeout,
    /// Anything else (safe message).
    Failed(String),
}

/// Why setup could not save.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// Another setup (on the device or over SSH) holds the lock.
    #[error("setup is already open on the device or in another SSH session")]
    Busy,
    /// The config breaks validation rules; nothing was written.
    #[error("the config has {} problem(s):\n  - {}", .0.len(), .0.join("\n  - "))]
    Invalid(Vec<String>),
    /// The store lacks secrets the config refers to; nothing was written.
    #[error("these secrets are not set: {}", .0.join(", "))]
    Missing(Vec<String>),
    /// Reading or writing a file failed.
    #[error("{0}")]
    Io(String),
    /// The store could not be encrypted.
    #[error(transparent)]
    Secrets(#[from] SecretsError),
    /// The store was saved but the config was not, so they may not match.
    #[error(
        "the secret store was saved but config.yaml was not (it still holds the previous setup; a copy is in {}); save again to finish",
        bak.display()
    )]
    Mismatched {
        /// Where the previous config was kept.
        bak: std::path::PathBuf,
    },
}
