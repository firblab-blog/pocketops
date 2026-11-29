//! The switch and port from `lldpcli -f json0 show neighbors details`.
//!
//! `json0` is lldpd's stable JSON shape: every element is a list of objects
//! and text sits under `value` (see lldpd's `tests/integration/
//! test_lldpcli.py`). VLANs come from `display_vlans` in lldpd's
//! `src/client/display.c`: `"vlan": [{"vlan-id": "20", "pvid": true,
//! "value": "<name>"}]`, a sibling of `chassis` and `port`, where `pvid`
//! marks the untagged VLAN (lldpd turns `yes`/`no` into booleans). VLANs are
//! only present when the switch sends the 802.1 VLAN TLVs.
//!
//! Everything a switch sends is cleaned (no control characters, capped)
//! before it can reach the screen.

use serde::Deserialize;

use crate::adapters::clean_name;

/// Most neighbours kept (one is normal; more means a hub or unmanaged
/// switch is in between).
const MAX_NEIGHBORS: usize = 16;
/// Most VLANs kept per neighbour.
const MAX_VLANS: usize = 256;

/// One LLDP neighbour as seen on a local interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    /// Local interface it was seen on.
    pub interface: String,
    /// The switch's system name.
    pub switch: Option<String>,
    /// The port ID.
    pub port_id: Option<String>,
    /// The port description.
    pub port_descr: Option<String>,
    /// VLANs the switch advertises for the port (empty when it sends none).
    pub vlans: Vec<VlanTlv>,
}

impl Neighbor {
    /// The untagged VLAN the switch advertises, if any.
    #[must_use]
    pub fn pvid(&self) -> Option<u16> {
        self.vlans.iter().find(|v| v.pvid).map(|v| v.id)
    }

    /// Tagged VLANs the switch advertises, sorted.
    #[must_use]
    pub fn tagged(&self) -> Vec<u16> {
        let mut t: Vec<u16> = self
            .vlans
            .iter()
            .filter(|v| !v.pvid)
            .map(|v| v.id)
            .collect();
        t.sort_unstable();
        t.dedup();
        t
    }
}

/// One advertised VLAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlanTlv {
    /// VLAN ID.
    pub id: u16,
    /// Whether this is the port's untagged (PVID) VLAN.
    pub pvid: bool,
    /// The VLAN name, if sent.
    pub name: Option<String>,
}

/// Output that isn't usable `json0`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LldpError {
    /// Not JSON of the expected shape. Never quotes the output.
    #[error("lldpcli output is not the expected JSON (line {line}, column {column})")]
    Parse {
        /// Line of the first error.
        line: usize,
        /// Column of the first error.
        column: usize,
    },
    /// More neighbours or VLANs than accepted.
    #[error("lldpcli reported more neighbours or VLANs than expected")]
    TooMany,
}

#[derive(Deserialize)]
struct Root {
    #[serde(default)]
    lldp: Vec<Lldp>,
}

#[derive(Deserialize)]
struct Lldp {
    #[serde(default)]
    interface: Vec<RawInterface>,
}

#[derive(Deserialize)]
struct RawInterface {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    chassis: Vec<RawChassis>,
    #[serde(default)]
    port: Vec<RawPort>,
    #[serde(default)]
    vlan: Vec<RawVlan>,
}

#[derive(Deserialize)]
struct RawChassis {
    #[serde(default)]
    name: Vec<Text>,
}

#[derive(Deserialize)]
struct RawPort {
    #[serde(default)]
    id: Vec<Text>,
    #[serde(default)]
    descr: Vec<Text>,
}

#[derive(Deserialize)]
struct Text {
    #[serde(default)]
    value: Option<String>,
}

#[derive(Deserialize)]
struct RawVlan {
    #[serde(rename = "vlan-id", default)]
    vlan_id: Option<String>,
    #[serde(default)]
    pvid: bool,
    #[serde(default)]
    value: Option<String>,
}

fn first(t: &[Text]) -> Option<String> {
    clean_name(t.first()?.value.as_deref())
}

/// Parse `lldpcli -f json0 show neighbors details` output. VLAN entries
/// with an ID outside 1-4094 are dropped (lldpd prints what the switch
/// sent).
///
/// # Errors
/// [`LldpError`] for output that isn't the expected shape or is too large.
pub fn parse(json: &[u8]) -> Result<Vec<Neighbor>, LldpError> {
    let root: Root = serde_json::from_slice(json).map_err(|e| LldpError::Parse {
        line: e.line(),
        column: e.column(),
    })?;
    let mut out = Vec::new();
    for raw in root.lldp.into_iter().flat_map(|l| l.interface) {
        if out.len() == MAX_NEIGHBORS || raw.vlan.len() > MAX_VLANS {
            return Err(LldpError::TooMany);
        }
        let vlans = raw
            .vlan
            .iter()
            .filter_map(|v| {
                let id: u16 = v.vlan_id.as_deref()?.parse().ok()?;
                (1..=4094).contains(&id).then(|| VlanTlv {
                    id,
                    pvid: v.pvid,
                    name: clean_name(v.value.as_deref()),
                })
            })
            .collect();
        let chassis = raw.chassis.first();
        let port = raw.port.first();
        out.push(Neighbor {
            interface: clean_name(raw.name.as_deref()).unwrap_or_default(),
            switch: chassis.and_then(|c| first(&c.name)),
            port_id: port.and_then(|p| first(&p.id)),
            port_descr: port.and_then(|p| first(&p.descr)),
            vlans,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// lldpd's own json0 test expectation (neighbours, details), with a VLAN
    /// list in the shape `display_vlans` writes.
    const UPSTREAM: &str = r#"{"lldp": [{"interface": [{
        "name": "eth0", "via": "LLDP", "rid": "1", "age": "0 day, 00:00:12",
        "chassis": [{"id": [{"type": "mac", "value": "00:00:00:00:00:02"}],
                     "name": [{"value": "ns-2.example.com"}],
                     "descr": [{"value": "Spectacular GNU/Linux 2016"}],
                     "mgmt-ip": [{"value": "fe80::200:ff:fe00:2"}],
                     "mgmt-iface": [{"value": "2"}],
                     "capability": [{"type": "Bridge", "enabled": false},
                                    {"type": "Wlan", "enabled": false}]}],
        "port": [{"id": [{"type": "mac", "value": "00:00:00:00:00:02"}],
                  "descr": [{"value": "eth1"}], "ttl": [{"value": "120"}]}],
        "vlan": [{"vlan-id": "20", "pvid": true, "value": "Services"},
                 {"vlan-id": "30", "pvid": false},
                 {"vlan-id": "9999", "pvid": false}]
    }]}]}"#;

    #[test]
    fn upstream_shape_parses() {
        let n = parse(UPSTREAM.as_bytes()).unwrap();
        assert_eq!(n.len(), 1);
        let n = &n[0];
        assert_eq!(n.interface, "eth0");
        assert_eq!(n.switch.as_deref(), Some("ns-2.example.com"));
        assert_eq!(n.port_id.as_deref(), Some("00:00:00:00:00:02"));
        assert_eq!(n.port_descr.as_deref(), Some("eth1"));
        assert_eq!(n.pvid(), Some(20));
        assert_eq!(n.tagged(), [30]);
        assert_eq!(n.vlans[0].name.as_deref(), Some("Services"));
    }

    #[test]
    fn no_neighbours_and_missing_fields_are_fine() {
        for empty in [
            r#"{"lldp": [{}]}"#,
            r#"{"lldp": []}"#,
            r#"{"lldp": [{"interface": []}]}"#,
            "{}",
        ] {
            assert_eq!(parse(empty.as_bytes()), Ok(vec![]), "{empty}");
        }
        let bare = parse(br#"{"lldp": [{"interface": [{"name": "eth0"}]}]}"#).unwrap();
        assert_eq!((bare[0].switch.as_ref(), bare[0].pvid()), (None, None));
    }

    #[test]
    fn hostile_names_are_cleaned_and_limits_hold() {
        let n = parse(
            br#"{"lldp":[{"interface":[{"name":"eth0","chassis":[{"name":[{"value":"sw\u001b[2J"}]}]}]}]}"#,
        )
        .unwrap();
        assert_eq!(n[0].switch.as_deref(), Some("sw[2J"));
        let many = format!(
            r#"{{"lldp":[{{"interface":[{}]}}]}}"#,
            vec![r#"{"name":"eth0"}"#; MAX_NEIGHBORS + 1].join(",")
        );
        assert_eq!(parse(many.as_bytes()), Err(LldpError::TooMany));
        assert!(matches!(
            parse(b"lldpd not running"),
            Err(LldpError::Parse { .. })
        ));
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_bytes_never_panic(body in prop::collection::vec(any::<u8>(), 0..512)) {
                let _ = parse(&body);
            }
        }
    }
}
