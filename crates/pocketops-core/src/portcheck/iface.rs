//! The wired interface's state from iproute2's JSON output:
//! `ip -j -4 addr show dev <if>` and `ip -j -4 route show default dev <if>`.
//!
//! Link-local addresses (169.254.0.0/16, what a port without DHCP leaves
//! you with) are dropped, so "no address" means no usable address.

use std::net::Ipv4Addr;

use serde::Deserialize;

use super::Ipv4Net;

/// Most addresses kept on one interface.
const MAX_ADDRS: usize = 16;

/// The interface's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Carrier present (`LOWER_UP`): a cable to a live port.
    pub carrier: bool,
    /// Usable IPv4 addresses.
    pub addrs: Vec<Addr>,
}

/// One IPv4 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addr {
    /// Address and prefix.
    pub net: Ipv4Net,
    /// Leased by DHCP (iproute2's `dynamic` flag) rather than static.
    pub dynamic: bool,
}

/// Output that isn't usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IfaceError {
    /// Not JSON of the expected shape. Never quotes the output.
    #[error("ip output is not the expected JSON (line {line}, column {column})")]
    Parse {
        /// Line of the first error.
        line: usize,
        /// Column of the first error.
        column: usize,
    },
    /// More entries than accepted, or an address that isn't IPv4.
    #[error("ip output has an unexpected address")]
    Unexpected,
}

fn parse_err(e: &serde_json::Error) -> IfaceError {
    IfaceError::Parse {
        line: e.line(),
        column: e.column(),
    }
}

#[derive(Deserialize)]
struct RawLink {
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    addr_info: Vec<RawAddr>,
}

#[derive(Deserialize)]
struct RawAddr {
    #[serde(default)]
    family: Option<String>,
    #[serde(default)]
    local: Option<String>,
    #[serde(default)]
    prefixlen: Option<u8>,
    #[serde(default)]
    dynamic: bool,
}

/// Parse `ip -j -4 addr show dev <if>`. `None` when the output lists no
/// interface.
///
/// # Errors
/// [`IfaceError`] for output that isn't the expected shape.
pub fn parse_addr(json: &[u8]) -> Result<Option<Link>, IfaceError> {
    let links: Vec<RawLink> = serde_json::from_slice(json).map_err(|e| parse_err(&e))?;
    let Some(raw) = links.into_iter().next() else {
        return Ok(None);
    };
    if raw.addr_info.len() > MAX_ADDRS {
        return Err(IfaceError::Unexpected);
    }
    let link_local = Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16);
    let mut addrs = Vec::new();
    for a in raw.addr_info {
        if a.family.as_deref() != Some("inet") {
            continue;
        }
        let ip: Ipv4Addr = a
            .local
            .as_deref()
            .and_then(|s| s.parse().ok())
            .ok_or(IfaceError::Unexpected)?;
        let net = a
            .prefixlen
            .and_then(|p| Ipv4Net::new(ip, p))
            .ok_or(IfaceError::Unexpected)?;
        if link_local.is_some_and(|ll| ll.contains(ip)) {
            continue;
        }
        addrs.push(Addr {
            net,
            dynamic: a.dynamic,
        });
    }
    Ok(Some(Link {
        carrier: raw.flags.iter().any(|f| f == "LOWER_UP"),
        addrs,
    }))
}

#[derive(Deserialize)]
struct RawRoute {
    #[serde(default)]
    gateway: Option<String>,
}

/// Parse `ip -j -4 route show default dev <if>`: the gateway of the first
/// default route, if any.
///
/// # Errors
/// [`IfaceError`] for output that isn't the expected shape.
pub fn parse_gateway(json: &[u8]) -> Result<Option<Ipv4Addr>, IfaceError> {
    let routes: Vec<RawRoute> = serde_json::from_slice(json).map_err(|e| parse_err(&e))?;
    match routes.into_iter().find_map(|r| r.gateway) {
        None => Ok(None),
        Some(g) => g.parse().map(Some).map_err(|_| IfaceError::Unexpected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str = r#"[{"ifindex":2,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],
        "mtu":1500,"qdisc":"pfifo_fast","operstate":"UP","group":"default","txqlen":1000,
        "addr_info":[{"family":"inet","local":"198.51.100.57","prefixlen":24,"broadcast":"198.51.100.255",
        "scope":"global","dynamic":true,"noprefixroute":true,"label":"eth0",
        "valid_life_time":86391,"preferred_life_time":86391},
        {"family":"inet","local":"169.254.7.9","prefixlen":16,"scope":"link","label":"eth0"}]}]"#;

    #[test]
    fn dhcp_address_and_carrier() {
        let l = parse_addr(ADDR.as_bytes()).unwrap().unwrap();
        assert!(l.carrier);
        assert_eq!(l.addrs.len(), 1, "link-local dropped");
        assert_eq!(l.addrs[0].net.to_string(), "198.51.100.57/24");
        assert!(l.addrs[0].dynamic);
    }

    #[test]
    fn no_cable_no_interface_and_bad_output() {
        let down = r#"[{"ifname":"eth0","flags":["NO-CARRIER","BROADCAST","MULTICAST","UP"],"addr_info":[]}]"#;
        let l = parse_addr(down.as_bytes()).unwrap().unwrap();
        assert!(!l.carrier && l.addrs.is_empty());
        assert_eq!(parse_addr(b"[]"), Ok(None));
        assert!(
            parse_addr(br#"[{"addr_info":[{"family":"inet","local":"x","prefixlen":24}]}]"#)
                .is_err()
        );
        assert!(
            parse_addr(br#"[{"addr_info":[{"family":"inet","local":"10.0.0.1","prefixlen":40}]}]"#)
                .is_err()
        );
        assert!(matches!(
            parse_addr(b"Device \"eth9\" does not exist."),
            Err(IfaceError::Parse { .. })
        ));
    }

    #[test]
    fn default_gateway() {
        let r = br#"[{"dst":"default","gateway":"198.51.100.1","protocol":"dhcp","prefsrc":"198.51.100.57","metric":100,"flags":[]}]"#;
        assert_eq!(parse_gateway(r), Ok(Some(Ipv4Addr::new(198, 51, 100, 1))));
        assert_eq!(parse_gateway(b"[]"), Ok(None));
        assert_eq!(
            parse_gateway(br#"[{"gateway":"fe80::1"}]"#),
            Err(IfaceError::Unexpected)
        );
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_bytes_never_panic(body in prop::collection::vec(any::<u8>(), 0..512)) {
                let _ = parse_addr(&body);
                let _ = parse_gateway(&body);
            }
        }
    }
}
