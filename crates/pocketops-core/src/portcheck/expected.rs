//! The expected map (`ports.yaml`): which VLAN each switch port should give,
//! and per VLAN its subnet, gateway and the reachability it should have.
//! Format reference: `docs/portcheck.md`.
//!
//! The file is local and trusted no more than config: it is size-capped and
//! fully validated before use, and targets are IP addresses only, so a check
//! never does a DNS lookup that could leave over another interface.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::Deserialize;

use super::Ipv4Net;

/// Largest file read.
pub const MAX_BYTES: u64 = 256 * 1024;
const MAX_VLANS: usize = 64;
const MAX_PORTS: usize = 512;
const MAX_REACH: usize = 32;
const MAX_TEXT: usize = 64;

/// The one format version this build reads.
pub const VERSION: u32 = 1;

/// The whole expected map.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    /// Format version, must be [`VERSION`].
    pub version: u32,
    /// VLANs by ID.
    #[serde(default)]
    pub vlans: Vec<Vlan>,
    /// Switch ports.
    #[serde(default)]
    pub ports: Vec<Port>,
}

/// One VLAN.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vlan {
    /// 802.1Q VLAN ID, 1-4094.
    pub id: u16,
    /// Short name, for example `Services`.
    pub name: String,
    /// The subnet DHCP hands out on this VLAN, written as the network
    /// address (`198.51.100.0/24`).
    pub subnet: Ipv4Net,
    /// The default gateway DHCP should give, inside `subnet`.
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    /// Reachability expected from this VLAN.
    #[serde(default)]
    pub reach: Vec<Reach>,
}

/// One reachability expectation: a TCP connect to `host:port`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reach {
    /// Short name, for example `vault`.
    pub name: String,
    /// IPv4 address (no host names: no DNS).
    pub host: Ipv4Addr,
    /// TCP port.
    pub port: u16,
    /// What the firewall should do.
    pub expect: Expect,
}

/// The expected result of a [`Reach`] check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    /// The connection should succeed.
    Open,
    /// The connection should not succeed (dropped or rejected).
    Blocked,
}

/// One switch port.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    /// The switch's LLDP system name, exactly as the switch sends it.
    pub switch: String,
    /// The port's LLDP port ID or port description, exactly as the switch
    /// sends it (for example `Port 4`; check with `lldpcli show neighbors`).
    pub port: String,
    /// What should be plugged in here, for the screen.
    #[serde(default)]
    pub device: Option<String>,
    /// The port profile's name, for the screen.
    #[serde(default)]
    pub profile: Option<String>,
    /// The untagged VLAN the port should give.
    pub native_vlan: u16,
    /// Tagged VLANs the port should carry. Omit to skip this check; `[]`
    /// for an access port. Only checkable when the switch advertises its
    /// VLANs over LLDP.
    #[serde(default)]
    pub tagged_vlans: Option<Vec<u16>>,
}

/// Why the expected map can't be used.
#[derive(Debug, thiserror::Error)]
pub enum ExpectedError {
    /// The file can't be read.
    #[error("cannot read the expected map {path}: {source}")]
    Io {
        /// The file.
        path: std::path::PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The file is larger than [`MAX_BYTES`].
    #[error("the expected map is larger than {MAX_BYTES} bytes")]
    TooLarge,
    /// Not valid YAML for this format.
    #[error("the expected map is not valid: {0}")]
    Parse(String),
    /// Valid YAML breaking the rules; every problem is listed.
    #[error("the expected map has {} problem(s): {}", .0.len(), .0.join("; "))]
    Invalid(Vec<String>),
}

fn valid_text(s: &str) -> bool {
    let n = s.chars().count();
    (1..=MAX_TEXT).contains(&n) && !s.chars().any(char::is_control) && s.trim() == s
}

const fn valid_vlan_id(id: u16) -> bool {
    id >= 1 && id <= 4094
}

impl Expected {
    /// Parse and validate YAML text.
    ///
    /// # Errors
    /// [`ExpectedError::TooLarge`], [`ExpectedError::Parse`] or
    /// [`ExpectedError::Invalid`].
    pub fn from_yaml(yaml: &str) -> Result<Self, ExpectedError> {
        if yaml.len() as u64 > MAX_BYTES {
            return Err(ExpectedError::TooLarge);
        }
        let e: Self =
            serde_saphyr::from_str(yaml).map_err(|err| ExpectedError::Parse(err.to_string()))?;
        let problems = e.problems();
        if problems.is_empty() {
            Ok(e)
        } else {
            Err(ExpectedError::Invalid(problems))
        }
    }

    /// Read, parse and validate a file, reading at most [`MAX_BYTES`].
    ///
    /// # Errors
    /// [`ExpectedError::Io`], or as [`Expected::from_yaml`].
    pub fn from_path(path: &Path) -> Result<Self, ExpectedError> {
        let io = |source| ExpectedError::Io {
            path: path.to_path_buf(),
            source,
        };
        let mut text = String::new();
        std::fs::File::open(path)
            .map_err(io)?
            .take(MAX_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(io)?;
        Self::from_yaml(&text)
    }

    /// The VLAN with this ID.
    #[must_use]
    pub fn vlan(&self, id: u16) -> Option<&Vlan> {
        self.vlans.iter().find(|v| v.id == id)
    }

    /// The VLAN whose subnet contains `ip`.
    #[must_use]
    pub fn vlan_for(&self, ip: Ipv4Addr) -> Option<&Vlan> {
        self.vlans.iter().find(|v| v.subnet.contains(ip))
    }

    /// The port entry for an LLDP switch name and port, matched exactly
    /// against the port ID or, failing that, the port description.
    #[must_use]
    pub fn port(&self, switch: &str, port_id: Option<&str>, descr: Option<&str>) -> Option<&Port> {
        let on_switch = |p: &&Port| p.switch == switch;
        let by = |name: Option<&str>| {
            let name = name?;
            self.ports.iter().filter(on_switch).find(|p| p.port == name)
        };
        by(port_id).or_else(|| by(descr))
    }

    fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.version != VERSION {
            out.push(format!(
                "version {} is not supported (expected {VERSION})",
                self.version
            ));
        }
        if self.vlans.len() > MAX_VLANS {
            out.push(format!("more than {MAX_VLANS} VLANs"));
        }
        if self.ports.len() > MAX_PORTS {
            out.push(format!("more than {MAX_PORTS} ports"));
        }
        let mut ids = BTreeSet::new();
        for v in &self.vlans {
            vlan_problems(v, &mut out);
            if !ids.insert(v.id) {
                out.push(format!("VLAN {} is listed more than once", v.id));
            }
        }
        for (i, a) in self.vlans.iter().enumerate() {
            for b in &self.vlans[i + 1..] {
                if a.subnet.contains(b.subnet.network()) || b.subnet.contains(a.subnet.network()) {
                    out.push(format!(
                        "VLANs {} and {} have overlapping subnets",
                        a.id, b.id
                    ));
                }
            }
        }
        let mut seen = BTreeSet::new();
        for p in &self.ports {
            let at = format!("port `{}` on `{}`", p.port, p.switch);
            if !valid_text(&p.switch) || !valid_text(&p.port) {
                out.push(format!(
                    "{at}: switch and port must be 1-{MAX_TEXT} characters, no control characters or outer spaces"
                ));
            }
            for t in [&p.device, &p.profile].into_iter().flatten() {
                if !valid_text(t) {
                    out.push(format!(
                        "{at}: device and profile must be 1-{MAX_TEXT} characters"
                    ));
                }
            }
            if !ids.contains(&p.native_vlan) {
                out.push(format!(
                    "{at}: native_vlan {} is not in `vlans`",
                    p.native_vlan
                ));
            }
            if let Some(tagged) = &p.tagged_vlans {
                if tagged.iter().any(|t| !valid_vlan_id(*t)) {
                    out.push(format!("{at}: tagged VLAN IDs must be 1-4094"));
                }
                if tagged.contains(&p.native_vlan) {
                    out.push(format!("{at}: the native VLAN can't also be tagged"));
                }
                if tagged.iter().collect::<BTreeSet<_>>().len() != tagged.len() {
                    out.push(format!("{at}: a tagged VLAN is listed twice"));
                }
            }
            if !seen.insert((&p.switch, &p.port)) {
                out.push(format!("{at} is listed more than once"));
            }
        }
        out
    }
}

fn vlan_problems(v: &Vlan, out: &mut Vec<String>) {
    let at = format!("VLAN {}", v.id);
    if !valid_vlan_id(v.id) {
        out.push(format!("{at}: ID must be 1-4094"));
    }
    if !valid_text(&v.name) {
        out.push(format!("{at}: name must be 1-{MAX_TEXT} characters"));
    }
    if !v.subnet.is_network() || v.subnet.prefix() < 8 || v.subnet.prefix() > 30 {
        out.push(format!(
            "{at}: subnet must be a network address with a /8 to /30 prefix, like {}/{}",
            v.subnet.network(),
            v.subnet.prefix()
        ));
    }
    if let Some(gw) = v.gateway
        && (!v.subnet.contains(gw) || gw == v.subnet.network())
    {
        out.push(format!(
            "{at}: gateway {gw} must be a host inside {}",
            v.subnet
        ));
    }
    if v.reach.len() > MAX_REACH {
        out.push(format!("{at}: more than {MAX_REACH} reach checks"));
    }
    for r in &v.reach {
        if !valid_text(&r.name) {
            out.push(format!("{at}: reach names must be 1-{MAX_TEXT} characters"));
        }
        let h = r.host;
        if h.is_unspecified() || h.is_broadcast() || h.is_multicast() || r.port == 0 {
            out.push(format!(
                "{at}: reach `{}` must target a unicast address and a port 1-65535",
                r.name
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r"
version: 1
vlans:
  - id: 10
    name: Management
    subnet: 192.0.2.0/24
    gateway: 192.0.2.1
  - id: 20
    name: Services
    subnet: 198.51.100.0/24
    gateway: 198.51.100.1
    reach:
      - { name: vault, host: 192.0.2.10, port: 8200, expect: open }
      - { name: pve-ui, host: 192.0.2.2, port: 8006, expect: blocked }
ports:
  - { switch: switch-03, port: Port 4, device: archive, profile: Services Access, native_vlan: 20, tagged_vlans: [] }
  - { switch: switch-03, port: Port 3, native_vlan: 10, tagged_vlans: [20] }
";

    #[test]
    fn good_map_loads_and_lookups_work() {
        let e = Expected::from_yaml(GOOD).unwrap();
        assert_eq!(e.vlan_for(Ipv4Addr::new(198, 51, 100, 57)).unwrap().id, 20);
        assert!(e.vlan_for(Ipv4Addr::new(10, 0, 0, 1)).is_none());
        assert_eq!(
            e.port("switch-03", Some("Port 4"), None)
                .unwrap()
                .device
                .as_deref(),
            Some("archive")
        );
        // Falls back to the description; never matches another switch.
        assert!(e.port("switch-03", Some("eth3"), Some("Port 3")).is_some());
        assert!(e.port("switch-01", Some("Port 4"), None).is_none());
        assert_eq!(e.vlan(20).unwrap().reach[1].expect, Expect::Blocked);
    }

    fn problems(yaml: &str) -> Vec<String> {
        match Expected::from_yaml(yaml) {
            Err(ExpectedError::Invalid(p)) => p,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn every_rule_is_reported() {
        let p = problems(
            r"
version: 1
vlans:
  - { id: 0, name: Zero, subnet: 203.0.113.0/24 }
  - { id: 20, name: A, subnet: 198.51.100.5/24, gateway: 203.0.113.1 }
  - { id: 20, name: B, subnet: 198.51.100.0/23 }
  - id: 30
    name: C
    subnet: 192.0.2.0/24
    reach: [ { name: x, host: 0.0.0.0, port: 0, expect: open } ]
ports:
  - { switch: 's', port: 'p', native_vlan: 99, tagged_vlans: [99, 5000, 7, 7] }
  - { switch: 's', port: 'p', native_vlan: 30 }
  - { switch: ' s', port: 'p', native_vlan: 30 }
",
        );
        for needle in [
            "VLAN 0: ID must be",
            "VLAN 20: subnet must be a network address",
            "VLAN 20: gateway 203.0.113.1",
            "VLAN 20 is listed more than once",
            "overlapping subnets",
            "reach `x` must target",
            "native_vlan 99 is not in",
            "tagged VLAN IDs must be 1-4094",
            "listed twice",
            "port `p` on `s` is listed more than once",
            "no control characters or outer spaces",
        ] {
            assert!(p.iter().any(|x| x.contains(needle)), "{needle}: {p:#?}");
        }
    }

    #[test]
    fn wrong_version_unknown_fields_and_size_are_refused() {
        assert!(problems("version: 2\n")[0].contains("version 2"));
        assert!(matches!(
            Expected::from_yaml("version: 1\nextra: 1\n"),
            Err(ExpectedError::Parse(_))
        ));
        assert!(matches!(
            Expected::from_yaml(
                "version: 1\nvlans:\n  - { id: 1, name: a, subnet: example.lan/24 }\n"
            ),
            Err(ExpectedError::Parse(_))
        ));
        let big = format!(
            "version: 1\n#{}\n",
            "x".repeat(usize::try_from(MAX_BYTES).unwrap())
        );
        assert!(matches!(
            Expected::from_yaml(&big),
            Err(ExpectedError::TooLarge)
        ));
    }
}
