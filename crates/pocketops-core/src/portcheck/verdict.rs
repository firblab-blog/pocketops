//! Compare one [`Observed`] run with the [`Expected`] map.
//!
//! Every line gets a [`Mark`]. The rules lean towards not passing: missing
//! data is `Unknown`, never `Pass`; a check the switch can't support (VLANs
//! not advertised) is `Info` and says so.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::model::Health;

use super::expected::{Expect, Expected, Port, Vlan};
use super::iface::Addr;
use super::lldp::Neighbor;
use super::observe::Observed;
use super::probe::Outcome;

/// How one line came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Matches the expected map.
    Pass,
    /// Worth a look, not wrong (for example a port not in the map).
    Warn,
    /// Doesn't match the expected map.
    Fail,
    /// Couldn't be checked (a tool failed, no LLDP).
    Unknown,
    /// Shown for information, nothing to check against.
    Info,
}

impl Mark {
    /// Health for colouring; `None` for [`Mark::Info`].
    #[must_use]
    pub const fn health(self) -> Option<Health> {
        match self {
            Self::Pass => Some(Health::Ok),
            Self::Warn => Some(Health::Warn),
            Self::Fail => Some(Health::Crit),
            Self::Unknown => Some(Health::Unknown),
            Self::Info => None,
        }
    }
}

/// What a line is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Topic {
    /// The expected map itself (only when it couldn't be used).
    Map,
    /// Cable, link and address.
    Link,
    /// Switch and port (LLDP), and the map entry.
    Switch,
    /// The untagged VLAN.
    Vlan,
    /// The default gateway.
    Gateway,
    /// Tagged VLANs.
    Tagged,
    /// One reach check, by its name in the map.
    Reach(String),
}

impl Topic {
    /// Short label, at most 7 characters for the fixed topics.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Map => "MAP",
            Self::Link => "LINK",
            Self::Switch => "SWITCH",
            Self::Vlan => "VLAN",
            Self::Gateway => "GATEWAY",
            Self::Tagged => "TAGGED",
            Self::Reach(name) => name,
        }
    }
}

/// One result line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// What it is about.
    pub topic: Topic,
    /// How it came out.
    pub mark: Mark,
    /// What was seen, and on a mismatch what was expected.
    pub text: String,
}

/// The whole result.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// Whether the check was compared with an expected map.
    pub with_map: bool,
    /// The port entry's device and profile, when the port is in the map.
    pub port_label: Option<String>,
    /// Lines in display order: link, switch, VLAN, gateway, tagged, then
    /// one per reach check.
    pub lines: Vec<Line>,
}

impl Report {
    /// The worst health of any line (`Ok` when every line is informational).
    #[must_use]
    pub fn worst(&self) -> Health {
        self.lines
            .iter()
            .filter_map(|l| l.mark.health())
            .max()
            .unwrap_or(Health::Ok)
    }

    /// Whether there is a verdict to give: the check was compared with a
    /// map, or the map was unusable (which is itself a verdict). A passing
    /// link line alone is not a comparison.
    #[must_use]
    pub fn compared(&self) -> bool {
        self.with_map || self.lines.iter().any(|l| l.topic == Topic::Map)
    }

    /// Put a line first saying the expected map couldn't be used (call
    /// with [`evaluate`]'s result for no map). `Unknown`: nothing could be
    /// compared, which must not read as a pass.
    #[must_use]
    pub fn with_map_problem(mut self, problem: impl Into<String>) -> Self {
        self.lines
            .insert(0, line(Topic::Map, Mark::Unknown, problem.into()));
        self
    }
}

fn line(topic: Topic, mark: Mark, text: impl Into<String>) -> Line {
    Line {
        topic,
        mark,
        text: text.into(),
    }
}

fn vlan_name(v: &Vlan) -> String {
    format!("{} {}", v.id, v.name)
}

fn expected_vlan(exp: &Expected, id: u16) -> String {
    exp.vlan(id).map_or_else(|| id.to_string(), vlan_name)
}

/// Compare `obs` with `exp`. Without a map every line is informational.
#[must_use]
pub fn evaluate(obs: &Observed, exp: Option<&Expected>) -> Report {
    let mut report = Report {
        with_map: exp.is_some(),
        ..Report::default()
    };
    let addr = link_line(obs, &mut report);

    let neighbor = switch_line(obs, exp, &mut report);
    let port = match (exp, neighbor) {
        (Some(e), Some(n)) => n
            .switch
            .as_deref()
            .and_then(|sw| e.port(sw, n.port_id.as_deref(), n.port_descr.as_deref())),
        _ => None,
    };
    if let Some(p) = port {
        let label = [p.device.as_deref(), p.profile.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ");
        report.port_label = (!label.is_empty()).then_some(label);
    }

    let Some(addr) = addr else {
        return report;
    };
    let vlan = exp.and_then(|e| e.vlan_for(addr.net.addr()));
    vlan_line(addr, exp, port, vlan, neighbor, &mut report);
    gateway_line(obs, vlan, &mut report);
    if let (Some(p), Some(n)) = (port, neighbor) {
        tagged_line(p, n, &mut report);
    }
    if let Some(v) = vlan {
        reach_lines(obs, v, &mut report);
    }
    report
}

/// The link line; returns the usable address when there is one.
fn link_line(obs: &Observed, report: &mut Report) -> Option<Addr> {
    let iface = &obs.interface;
    let (mark, text, addr) = match &obs.link {
        Err(e) => (Mark::Unknown, e.clone(), None),
        Ok(None) => (Mark::Fail, format!("no interface {iface}"), None),
        Ok(Some(l)) if !l.carrier => (Mark::Fail, format!("{iface}: no cable or no link"), None),
        Ok(Some(l)) => match l.addrs.first() {
            None => (Mark::Fail, format!("{iface} up, no DHCP address"), None),
            Some(a) => {
                let how = if a.dynamic { "dhcp" } else { "static" };
                (Mark::Pass, format!("{} {how} on {iface}", a.net), Some(*a))
            }
        },
    };
    report.lines.push(line(Topic::Link, mark, text));
    addr
}

fn switch_line<'a>(
    obs: &'a Observed,
    exp: Option<&Expected>,
    report: &mut Report,
) -> Option<&'a Neighbor> {
    let neighbors = match &obs.lldp {
        Err(e) => {
            report
                .lines
                .push(line(Topic::Switch, Mark::Unknown, e.clone()));
            return None;
        }
        Ok(n) => n,
    };
    let mine: Vec<&Neighbor> = neighbors
        .iter()
        .filter(|n| n.interface == obs.interface || n.interface.is_empty())
        .collect();
    let Some(n) = mine.first().copied() else {
        report.lines.push(line(
            Topic::Switch,
            Mark::Unknown,
            "no LLDP from the switch",
        ));
        return None;
    };
    let port = n
        .port_id
        .as_deref()
        .or(n.port_descr.as_deref())
        .unwrap_or("?");
    let mut text = format!("{} {port}", n.switch.as_deref().unwrap_or("?"));
    if mine.len() > 1 {
        let _ = write!(text, " (+{} more neighbours)", mine.len() - 1);
    }
    let mark = match exp {
        None => Mark::Info,
        Some(e) => {
            let known = n
                .switch
                .as_deref()
                .and_then(|sw| e.port(sw, n.port_id.as_deref(), n.port_descr.as_deref()));
            if known.is_some() {
                // Several neighbours means something unexpected sits in
                // between (a hub, an unmanaged switch).
                if mine.len() > 1 {
                    Mark::Warn
                } else {
                    Mark::Pass
                }
            } else {
                text.push_str(": not in the expected map");
                Mark::Warn
            }
        }
    };
    report.lines.push(line(Topic::Switch, mark, text));
    Some(n)
}

fn vlan_line(
    addr: Addr,
    exp: Option<&Expected>,
    port: Option<&Port>,
    vlan: Option<&Vlan>,
    neighbor: Option<&Neighbor>,
    report: &mut Report,
) {
    let subnet = format!("{}/{}", addr.net.network(), addr.net.prefix());
    let seen = vlan.map_or_else(|| format!("{subnet}, no known VLAN"), vlan_name);
    let pvid = neighbor.and_then(Neighbor::pvid);
    let (mark, text) = match (exp, port) {
        (None, _) => (Mark::Info, subnet),
        (Some(_), None) => (
            if vlan.is_some() {
                Mark::Info
            } else {
                Mark::Warn
            },
            seen,
        ),
        (Some(e), Some(p)) => {
            let want = expected_vlan(e, p.native_vlan);
            if vlan.is_none_or(|v| v.id != p.native_vlan) {
                (Mark::Fail, format!("{seen}, expected {want}"))
            } else if let Some(pv) = pvid.filter(|pv| *pv != p.native_vlan) {
                (Mark::Fail, format!("switch PVID {pv}, expected {want}"))
            } else {
                (Mark::Pass, seen)
            }
        }
    };
    report.lines.push(line(Topic::Vlan, mark, text));
}

fn gateway_line(obs: &Observed, vlan: Option<&Vlan>, report: &mut Report) {
    let want: Option<Ipv4Addr> = vlan.and_then(|v| v.gateway);
    let (mark, text) = match (&obs.gateway, want) {
        (Err(e), _) => (Mark::Unknown, e.clone()),
        (Ok(None), _) => (Mark::Fail, "no default route".to_owned()),
        (Ok(Some(g)), Some(w)) if *g == w => (Mark::Pass, g.to_string()),
        (Ok(Some(g)), Some(w)) => (Mark::Fail, format!("{g}, expected {w}")),
        (Ok(Some(g)), None) => (Mark::Info, g.to_string()),
    };
    report.lines.push(line(Topic::Gateway, mark, text));
}

fn list(ids: &[u16]) -> String {
    if ids.is_empty() {
        "none".to_owned()
    } else {
        ids.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
    }
}

fn tagged_line(port: &Port, n: &Neighbor, report: &mut Report) {
    let Some(want) = &port.tagged_vlans else {
        return;
    };
    let mut want = want.clone();
    want.sort_unstable();
    let (mark, text) = if n.vlans.is_empty() {
        (Mark::Info, "not advertised by switch".to_owned())
    } else {
        let seen = n.tagged();
        if seen == want {
            (Mark::Pass, list(&seen))
        } else {
            (
                Mark::Fail,
                format!("{}, expected {}", list(&seen), list(&want)),
            )
        }
    };
    report.lines.push(line(Topic::Tagged, mark, text));
}

fn reach_lines(obs: &Observed, vlan: &Vlan, report: &mut Report) {
    if obs.reach.len() != vlan.reach.len() {
        // Not probed (no carrier) or out of step: say nothing rather than
        // pair results with the wrong targets.
        return;
    }
    for (r, outcome) in vlan.reach.iter().zip(&obs.reach) {
        let target = format!("{}:{}", r.host, r.port);
        let (mark, text) = match (r.expect, outcome) {
            (_, Outcome::Error) => (Mark::Unknown, format!("{} {target}", outcome.text())),
            (Expect::Open, Outcome::Open) => (Mark::Pass, format!("open {target}")),
            (Expect::Open, o) => (Mark::Fail, format!("{}, expected open {target}", o.text())),
            (Expect::Blocked, Outcome::Open) => {
                (Mark::Fail, format!("open, expected blocked {target}"))
            }
            // A reset comes from the host itself: the zone policy let the
            // packet through and only the host firewall (or a closed port)
            // stopped it.
            (Expect::Blocked, Outcome::Refused) => (
                Mark::Warn,
                format!("refused: zone policy let it through {target}"),
            ),
            (Expect::Blocked, o) => (Mark::Pass, format!("blocked ({}) {target}", o.text())),
        };
        report
            .lines
            .push(line(Topic::Reach(r.name.clone()), mark, text));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portcheck::Ipv4Net;
    use crate::portcheck::iface::Link;
    use crate::portcheck::lldp::VlanTlv;

    const MAP: &str = r"
version: 1
vlans:
  - { id: 10, name: Management, subnet: 192.0.2.0/24, gateway: 192.0.2.1 }
  - id: 20
    name: Services
    subnet: 198.51.100.0/24
    gateway: 198.51.100.1
    reach:
      - { name: dns, host: 198.51.100.1, port: 53, expect: open }
      - { name: vault, host: 192.0.2.10, port: 8200, expect: open }
      - { name: pve-ui, host: 192.0.2.2, port: 8006, expect: blocked }
      - { name: ssh-mgmt, host: 192.0.2.2, port: 22, expect: blocked }
ports:
  - { switch: switch-03, port: Port 4, device: archive, profile: Services Access, native_vlan: 20, tagged_vlans: [] }
";

    fn map() -> Expected {
        Expected::from_yaml(MAP).unwrap()
    }

    fn neighbor(port: &str, vlans: Vec<VlanTlv>) -> Neighbor {
        Neighbor {
            interface: "eth0".into(),
            switch: Some("switch-03".into()),
            port_id: Some(port.into()),
            port_descr: None,
            vlans,
        }
    }

    fn obs(ip: [u8; 4], port: &str, reach: Vec<Outcome>) -> Observed {
        Observed {
            interface: "eth0".into(),
            link: Ok(Some(Link {
                carrier: true,
                addrs: vec![Addr {
                    net: Ipv4Net::new(Ipv4Addr::from(ip), 24).unwrap(),
                    dynamic: true,
                }],
            })),
            gateway: Ok(Some(Ipv4Addr::new(ip[0], ip[1], ip[2], 1))),
            lldp: Ok(vec![neighbor(port, vec![])]),
            reach,
        }
    }

    fn marks(r: &Report) -> Vec<(&str, Mark)> {
        r.lines.iter().map(|l| (l.topic.label(), l.mark)).collect()
    }

    #[test]
    fn the_right_port_passes_everything() {
        use Outcome::{Open, Timeout, Unreachable};
        let r = evaluate(
            &obs(
                [198, 51, 100, 57],
                "Port 4",
                vec![Open, Open, Timeout, Unreachable],
            ),
            Some(&map()),
        );
        assert_eq!(
            marks(&r),
            [
                ("LINK", Mark::Pass),
                ("SWITCH", Mark::Pass),
                ("VLAN", Mark::Pass),
                ("GATEWAY", Mark::Pass),
                ("TAGGED", Mark::Info),
                ("dns", Mark::Pass),
                ("vault", Mark::Pass),
                ("pve-ui", Mark::Pass),
                ("ssh-mgmt", Mark::Pass),
            ]
        );
        assert_eq!(r.port_label.as_deref(), Some("archive, Services Access"));
        assert_eq!(r.lines[2].text, "20 Services");
        assert_eq!(r.lines[7].text, "blocked (no answer) 192.0.2.2:8006");
        assert_eq!(r.worst(), Health::Ok);
    }

    #[test]
    fn wrong_vlan_and_firewall_holes_fail() {
        use Outcome::{Open, Refused, Timeout};
        // Port 4 should be VLAN 20 but gave a Management address.
        let r = evaluate(&obs([192, 0, 2, 99], "Port 4", vec![]), Some(&map()));
        assert_eq!(r.lines[2].mark, Mark::Fail);
        assert_eq!(r.lines[2].text, "10 Management, expected 20 Services");
        assert_eq!(r.worst(), Health::Crit);

        let r = evaluate(
            &obs(
                [198, 51, 100, 57],
                "Port 4",
                vec![Open, Timeout, Open, Refused],
            ),
            Some(&map()),
        );
        let reach: Vec<_> = r.lines[5..]
            .iter()
            .map(|l| (l.mark, l.text.as_str()))
            .collect();
        assert_eq!(
            reach,
            [
                (Mark::Pass, "open 198.51.100.1:53"),
                (Mark::Fail, "no answer, expected open 192.0.2.10:8200"),
                (Mark::Fail, "open, expected blocked 192.0.2.2:8006"),
                (
                    Mark::Warn,
                    "refused: zone policy let it through 192.0.2.2:22"
                ),
            ]
        );
    }

    #[test]
    fn switch_pvid_and_tagged_vlans_are_checked_when_advertised() {
        let mut o = obs([198, 51, 100, 57], "Port 4", vec![]);
        o.lldp = Ok(vec![neighbor(
            "Port 4",
            vec![
                VlanTlv {
                    id: 10,
                    pvid: true,
                    name: None,
                },
                VlanTlv {
                    id: 30,
                    pvid: false,
                    name: None,
                },
            ],
        )]);
        let mut m = map();
        m.vlans[1].reach.clear();
        let r = evaluate(&o, Some(&m));
        assert_eq!(
            (r.lines[2].mark, r.lines[2].text.as_str()),
            (Mark::Fail, "switch PVID 10, expected 20 Services")
        );
        assert_eq!(
            (r.lines[4].mark, r.lines[4].text.as_str()),
            (Mark::Fail, "30, expected none")
        );
    }

    #[test]
    fn unknown_ports_missing_data_and_no_map() {
        let m = map();
        let r = evaluate(&obs([198, 51, 100, 57], "Port 9", vec![]), Some(&m));
        assert_eq!(r.lines[1].mark, Mark::Warn);
        assert!(r.lines[1].text.ends_with("not in the expected map"));
        assert!(r.port_label.is_none());

        let mut o = obs([198, 51, 100, 57], "Port 4", vec![]);
        o.lldp = Err("lldpd is not installed".into());
        o.gateway = Ok(None);
        let r = evaluate(&o, Some(&m));
        assert_eq!(marks(&r)[1], ("SWITCH", Mark::Unknown));
        assert_eq!(marks(&r)[3], ("GATEWAY", Mark::Fail));

        let mut o = obs([0; 4], "Port 4", vec![]);
        o.link = Ok(Some(Link {
            carrier: false,
            addrs: vec![],
        }));
        let r = evaluate(&o, Some(&m));
        assert_eq!(
            (r.lines[0].mark, r.lines[0].text.as_str()),
            (Mark::Fail, "eth0: no cable or no link")
        );
        assert_eq!(r.lines.len(), 2, "nothing past the link without an address");

        let r = evaluate(&obs([198, 51, 100, 57], "Port 4", vec![]), None);
        assert!(r.lines[1..].iter().all(|l| l.mark == Mark::Info), "{r:#?}");
        assert_eq!(r.worst(), Health::Ok);
    }

    #[test]
    fn a_map_problem_comes_first_and_is_never_ok() {
        let r = evaluate(&obs([198, 51, 100, 57], "Port 4", vec![]), None);
        // The link line passes, but nothing was compared with a map.
        assert_eq!(r.lines[0].mark, Mark::Pass);
        assert!(!r.compared());
        assert!(evaluate(&obs([198, 51, 100, 57], "Port 4", vec![]), Some(&map())).compared());
        let r = r.with_map_problem("expected map unusable: version 2");
        assert_eq!(marks(&r)[0], ("MAP", Mark::Unknown));
        assert!(r.compared());
        assert_eq!(r.worst(), Health::Unknown);
    }

    #[test]
    fn mismatched_probe_counts_are_not_reported() {
        let r = evaluate(
            &obs([198, 51, 100, 57], "Port 4", vec![Outcome::Open]),
            Some(&map()),
        );
        assert!(!r.lines.iter().any(|l| matches!(l.topic, Topic::Reach(_))));
    }
}
