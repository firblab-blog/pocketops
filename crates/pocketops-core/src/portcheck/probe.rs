//! Reachability probes: a plain TCP connect, closed as soon as it succeeds.
//! Nothing is sent.
//!
//! On Linux each probe is pinned to the wired interface with
//! `SO_BINDTODEVICE`, which needs no privileges since Linux 5.7. Without
//! the pin, a probe could succeed over the Wi-Fi and show a false ✓; if the
//! pin fails the probe reports [`Outcome::Error`] instead of running
//! unpinned. Other systems can't pin and only probe when no device is
//! given (development).

use std::io::ErrorKind;
use std::net::SocketAddrV4;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

/// Time limit for one connect.
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// What a connect attempt found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Connected.
    Open,
    /// Refused (TCP reset): the host answered, nothing listening or a
    /// host firewall rejecting.
    Refused,
    /// No answer in time: dropped by a firewall, or the host is down.
    Timeout,
    /// An ICMP unreachable or no route: rejected by a firewall, or no path.
    Unreachable,
    /// The probe couldn't run (for example the interface pin failed).
    Error,
}

impl Outcome {
    /// Short text for the screen.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Refused => "refused",
            Self::Timeout => "no answer",
            Self::Unreachable => "unreachable",
            Self::Error => "probe failed",
        }
    }
}

/// Connect to `target`, pinned to `device` when given.
#[must_use]
pub fn tcp(target: SocketAddrV4, device: Option<&str>, timeout: Duration) -> Outcome {
    let Ok(socket) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
        return Outcome::Error;
    };
    if let Some(dev) = device
        && !pin(&socket, dev)
    {
        return Outcome::Error;
    }
    match socket.connect_timeout(&target.into(), timeout) {
        Ok(()) => Outcome::Open,
        Err(e) => match e.kind() {
            ErrorKind::ConnectionRefused => Outcome::Refused,
            ErrorKind::TimedOut | ErrorKind::WouldBlock => Outcome::Timeout,
            ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => Outcome::Unreachable,
            _ => Outcome::Error,
        },
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn pin(socket: &Socket, device: &str) -> bool {
    socket.bind_device(Some(device.as_bytes())).is_ok()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
const fn pin(_socket: &Socket, _device: &str) -> bool {
    false
}

/// Probe every target at once (each on its own thread, so the whole check
/// takes about one [`TIMEOUT`]), results in the same order.
#[must_use]
pub fn all(targets: &[SocketAddrV4], device: Option<&str>, timeout: Duration) -> Vec<Outcome> {
    std::thread::scope(|s| {
        let handles: Vec<_> = targets
            .iter()
            .map(|t| s.spawn(move || tcp(*t, device, timeout)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(Outcome::Error))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn open_and_refused_on_localhost() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let open = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
        // Linux (CI and the device): a port bound but not listening refuses
        // connects and stays ours for the whole test, so a parallel test
        // can't bind it and turn it Open. macOS silently drops connects to
        // such a port (a timeout, not a refusal), so there the port is bound
        // and released, which a parallel test could rarely reuse.
        let reserved = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        reserved
            .bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();
        let closed = reserved.local_addr().unwrap().as_socket_ipv4().unwrap();
        #[cfg(not(target_os = "linux"))]
        drop(reserved);
        let r = all(&[open, closed], None, Duration::from_secs(2));
        assert_eq!(r, [Outcome::Open, Outcome::Refused]);
    }

    #[test]
    fn a_device_that_cannot_be_pinned_never_probes_unpinned() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let open = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
        assert_eq!(
            tcp(open, Some("no-such-if0"), Duration::from_secs(2)),
            Outcome::Error
        );
    }

    #[test]
    fn unanswered_is_not_open() {
        // TEST-NET-1: never routed, so it is never open. How it fails depends
        // on the network: a timeout, unreachable, or refused where a firewall
        // rejects on the target's behalf (Kubernetes network policies do).
        let r = tcp(
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9),
            None,
            Duration::from_millis(300),
        );
        assert_ne!(r, Outcome::Open);
    }
}
