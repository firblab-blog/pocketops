//! One module per screen. Each exposes a `draw` function taking any `Rgb565`
//! draw target and the current snapshot.

pub mod alerts;
#[cfg(unix)]
pub mod console;
pub mod k8s;
pub mod kuma;
pub mod launcher;
pub mod portcheck;
pub mod proxmox;
pub mod setup;
pub mod unlock;

/// Navigation input for list screens (PROXMOX, ALERTS, K8S, PORTCHECK). A screen
/// ignores keys it has no use for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    /// Previous row.
    Up,
    /// Next row.
    Down,
    /// Open the selected row.
    Enter,
    /// Back to the list.
    Back,
}
