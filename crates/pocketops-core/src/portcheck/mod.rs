//! PORTCHECK: which switch port and VLAN is this device plugged into, and is
//! that what the lab's expected map says? Optionally also: does the
//! firewall let this VLAN reach what it should, and block what it should?
//!
//! The pieces, each testable on its own:
//! - [`expected`]: the expected map (`ports.yaml`), written by hand or
//!   generated from the switch config (`FirbLab`: Terraform Layer 00).
//! - [`lldp`]: the switch and port from `lldpcli -f json0`.
//! - [`iface`]: the wired interface's address and default gateway from
//!   `ip -j`.
//! - [`probe`]: TCP connect tests pinned to the wired interface, so a
//!   result can never come from the Wi-Fi.
//! - [`tools`]: runs `lldpcli` and `ip` safely (absolute path, no shell,
//!   empty environment, bounded output and time).
//! - [`verdict`]: compares what was seen with what was expected.
//! - [`observe`]: runs everything for one check.
//!
//! Nothing here needs root. See `docs/portcheck.md` for the expected-map
//! format and the device requirements.

pub mod expected;
pub mod iface;
pub mod lldp;
pub mod observe;
pub mod probe;
pub mod tools;
pub mod verdict;

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// An IPv4 address with a prefix length, like `198.51.100.57/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    /// `None` when `prefix` is above 32.
    #[must_use]
    pub const fn new(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        if prefix > 32 {
            None
        } else {
            Some(Self { addr, prefix })
        }
    }

    /// The address part.
    #[must_use]
    pub const fn addr(self) -> Ipv4Addr {
        self.addr
    }

    /// The prefix length.
    #[must_use]
    pub const fn prefix(self) -> u8 {
        self.prefix
    }

    const fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    /// The network address (host bits cleared).
    #[must_use]
    pub const fn network(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.addr.to_bits() & self.mask())
    }

    /// Whether `ip` is inside this network.
    #[must_use]
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        ip.to_bits() & self.mask() == self.network().to_bits()
    }

    /// Whether the address is the network address itself (`10.0.0.0/8`,
    /// not `10.1.2.3/8`): how a subnet is written in the expected map.
    #[must_use]
    pub const fn is_network(self) -> bool {
        self.addr.to_bits() == self.network().to_bits()
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Error parsing an [`Ipv4Net`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("expected an IPv4 network like 198.51.100.0/24")]
pub struct BadNet;

impl FromStr for Ipv4Net {
    type Err = BadNet;

    fn from_str(s: &str) -> Result<Self, BadNet> {
        let (a, p) = s.split_once('/').ok_or(BadNet)?;
        // Digits only: `u8::from_str` would accept a leading `+`.
        if p.is_empty() || p.len() > 2 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BadNet);
        }
        let addr: Ipv4Addr = a.parse().map_err(|_| BadNet)?;
        let prefix: u8 = p.parse().map_err(|_| BadNet)?;
        Self::new(addr, prefix).ok_or(BadNet)
    }
}

impl<'de> serde::Deserialize<'de> for Ipv4Net {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_contains() {
        let n: Ipv4Net = "198.51.100.0/24".parse().unwrap();
        assert!(n.is_network());
        assert!(n.contains(Ipv4Addr::new(198, 51, 100, 255)));
        // The first address past the network's end is outside it.
        let edge: Ipv4Net = "198.51.100.0/25".parse().unwrap();
        assert!(edge.contains(Ipv4Addr::new(198, 51, 100, 127)));
        assert!(!edge.contains(Ipv4Addr::new(198, 51, 100, 128)));
        let h: Ipv4Net = "198.51.100.57/24".parse().unwrap();
        assert!(!h.is_network());
        assert_eq!(h.network(), Ipv4Addr::new(198, 51, 100, 0));
        let all: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(Ipv4Addr::BROADCAST));
        let one: Ipv4Net = "10.0.0.1/32".parse().unwrap();
        assert!(one.contains(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!one.contains(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn rejects_malformed() {
        for s in [
            "198.51.100.0",
            "198.51.100.0/33",
            "198.51.100.0/+8",
            "198.51.100.0/",
            "a/24",
            "198.51.100.0/024",
            "::1/128",
        ] {
            assert!(s.parse::<Ipv4Net>().is_err(), "{s}");
        }
    }
}
