//! Proxmox VE adapter.
//!
//! One read-only request, `GET /api2/json/cluster/resources`, returns nodes,
//! guests (VMs and containers) and storage in one list. It works on single
//! nodes and clusters. Use an API token with the `PVEAuditor` role.
//!
//! Everything from the server is validated before use (see
//! docs/network-security.md section 6): numbers are range-checked, names are
//! stripped of control characters and length-capped, and anything that can't
//! be trusted becomes "unknown", never "healthy".

use std::collections::BTreeMap;
use std::time::Duration;

use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroizing;

#[cfg(test)]
use super::MAX_NAME;
use super::clean_name;
use crate::config::ProxmoxSource;
use crate::model::{AreaStatus, Health};
use crate::net::{Client, NetError, SecretHeader};

/// API path for the cluster resource list.
pub const RESOURCES_PATH: &str = "/api2/json/cluster/resources";
/// Most resources accepted in one response.
const MAX_ENTRIES: usize = 4096;
/// Memory, disk or storage use at or above this fraction is a warning.
pub const HIGH_USAGE: f64 = 0.90;
/// Label on the HOME screen.
pub const LABEL: &str = "PROXMOX";

/// Errors from the Proxmox adapter.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxmoxError {
    /// The request failed.
    #[error(transparent)]
    Net(#[from] NetError),
    /// The response listed more resources than accepted.
    #[error("Proxmox returned more than {MAX_ENTRIES} resources")]
    TooManyResources,
    /// The source URL cannot be combined with the API path.
    #[error("invalid Proxmox URL")]
    BadUrl,
}

// ---------------------------------------------------------------------------
// Wire format (only the fields we use; others are ignored)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Envelope {
    data: Vec<RawResource>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawResource {
    #[serde(rename = "type")]
    kind: String,
    node: Option<String>,
    name: Option<String>,
    storage: Option<String>,
    status: Option<String>,
    vmid: Option<u64>,
    cpu: Option<f64>,
    mem: Option<f64>,
    maxmem: Option<f64>,
    disk: Option<f64>,
    maxdisk: Option<f64>,
    uptime: Option<f64>,
    template: Option<u8>,
}

// ---------------------------------------------------------------------------
// Validated model
// ---------------------------------------------------------------------------

/// Used and total amounts (bytes). Always `0 <= used <= total`, `total > 0`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Usage {
    /// Used amount.
    pub used: f64,
    /// Total amount.
    pub total: f64,
}

impl Usage {
    /// Validate a used/total pair from the server.
    fn new(used: Option<f64>, total: Option<f64>) -> Option<Self> {
        let (used, total) = (used?, total?);
        let ok = used.is_finite() && total.is_finite() && used >= 0.0 && total > 0.0;
        // Allow tiny rounding over 100%, clamp it; reject anything absurd.
        (ok && used <= total * 1.01).then(|| Self {
            used: used.min(total),
            total,
        })
    }

    /// Fraction used, `0.0..=1.0`.
    #[must_use]
    pub fn fraction(self) -> f64 {
        self.used / self.total
    }

    /// `Warn` at or above [`HIGH_USAGE`], otherwise `Ok`.
    #[must_use]
    pub fn health(self) -> Health {
        if self.fraction() >= HIGH_USAGE {
            Health::Warn
        } else {
            Health::Ok
        }
    }
}

/// Node reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    /// Online and reporting.
    Online,
    /// Reported offline by the cluster.
    Offline,
    /// Status missing or unrecognized.
    Unknown,
}

/// A Proxmox node.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// Node name.
    pub name: String,
    /// Reachability.
    pub state: NodeState,
    /// CPU use, `0.0..=1.0`.
    pub cpu: Option<f64>,
    /// Memory.
    pub mem: Option<Usage>,
    /// Root filesystem.
    pub disk: Option<Usage>,
    /// Time since boot.
    pub uptime: Option<Duration>,
}

impl Node {
    /// This node's own health: offline is critical, unknown status is
    /// unknown, and an online node warns on high memory or root disk use.
    /// CPU is not judged: short spikes are normal.
    #[must_use]
    pub fn health(&self) -> Health {
        match self.state {
            NodeState::Offline => Health::Crit,
            NodeState::Unknown => Health::Unknown,
            NodeState::Online => [self.mem, self.disk]
                .into_iter()
                .flatten()
                .map(Usage::health)
                .max()
                .unwrap_or(Health::Ok),
        }
    }
}

/// VM or container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestKind {
    /// QEMU virtual machine.
    Vm,
    /// LXC container.
    Container,
}

/// Guest run state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestState {
    /// Running.
    Running,
    /// Stopped (often intentional; not a problem by itself).
    Stopped,
    /// Paused or suspended.
    Paused,
    /// Anything else.
    Other,
}

/// A VM or container (templates are skipped).
#[derive(Debug, Clone, PartialEq)]
pub struct Guest {
    /// VM/CT ID.
    pub vmid: u64,
    /// Name.
    pub name: String,
    /// Node it runs on.
    pub node: String,
    /// VM or container.
    pub kind: GuestKind,
    /// Run state.
    pub state: GuestState,
    /// CPU use, `0.0..=1.0` (of its allocated cores).
    pub cpu: Option<f64>,
    /// Memory.
    pub mem: Option<Usage>,
}

/// A storage on a node.
#[derive(Debug, Clone, PartialEq)]
pub struct Storage {
    /// Storage ID.
    pub name: String,
    /// Node.
    pub node: String,
    /// Space.
    pub usage: Option<Usage>,
    /// Reported available.
    pub available: bool,
}

/// Everything read from Proxmox, validated.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProxmoxStatus {
    /// Nodes, sorted by name.
    pub nodes: Vec<Node>,
    /// Guests, sorted by VMID.
    pub guests: Vec<Guest>,
    /// Storage, sorted by node then name.
    pub storage: Vec<Storage>,
}

fn fraction(v: Option<f64>) -> Option<f64> {
    v.filter(|f| f.is_finite() && (0.0..=1.0).contains(f))
}

fn uptime(v: Option<f64>) -> Option<Duration> {
    v.filter(|s| s.is_finite() && *s >= 0.0 && *s < 1e12)
        .and_then(|s| Duration::try_from_secs_f64(s).ok())
}

impl ProxmoxStatus {
    fn from_raw(raw: Vec<RawResource>) -> Result<Self, ProxmoxError> {
        if raw.len() > MAX_ENTRIES {
            return Err(ProxmoxError::TooManyResources);
        }
        let mut status = Self::default();
        for r in raw {
            match r.kind.as_str() {
                "node" => {
                    let Some(name) = clean_name(r.node.as_deref().or(r.name.as_deref())) else {
                        continue;
                    };
                    let state = match r.status.as_deref() {
                        Some("online") => NodeState::Online,
                        Some("offline") => NodeState::Offline,
                        _ => NodeState::Unknown,
                    };
                    status.nodes.push(Node {
                        name,
                        state,
                        cpu: fraction(r.cpu),
                        mem: Usage::new(r.mem, r.maxmem),
                        disk: Usage::new(r.disk, r.maxdisk),
                        uptime: uptime(r.uptime),
                    });
                }
                "qemu" | "lxc" => {
                    if r.template == Some(1) {
                        continue;
                    }
                    let (Some(vmid), Some(node)) = (r.vmid, clean_name(r.node.as_deref())) else {
                        continue;
                    };
                    let state = match r.status.as_deref() {
                        Some("running") => GuestState::Running,
                        Some("stopped") => GuestState::Stopped,
                        Some("paused" | "suspended") => GuestState::Paused,
                        _ => GuestState::Other,
                    };
                    status.guests.push(Guest {
                        vmid,
                        name: clean_name(r.name.as_deref()).unwrap_or_else(|| vmid.to_string()),
                        node,
                        kind: if r.kind == "qemu" {
                            GuestKind::Vm
                        } else {
                            GuestKind::Container
                        },
                        state,
                        cpu: fraction(r.cpu),
                        mem: Usage::new(r.mem, r.maxmem),
                    });
                }
                "storage" => {
                    let (Some(name), Some(node)) = (
                        clean_name(r.storage.as_deref().or(r.name.as_deref())),
                        clean_name(r.node.as_deref()),
                    ) else {
                        continue;
                    };
                    status.storage.push(Storage {
                        name,
                        node,
                        usage: Usage::new(r.disk, r.maxdisk),
                        available: r.status.as_deref() == Some("available"),
                    });
                }
                _ => {}
            }
        }
        status.nodes.sort_by(|a, b| a.name.cmp(&b.name));
        status.guests.sort_by_key(|g| g.vmid);
        status
            .storage
            .sort_by(|a, b| (&a.node, &a.name).cmp(&(&b.node, &b.name)));
        Ok(status)
    }

    /// Parse a response body (for tests and fuzzing; `fetch` goes through
    /// `core::net`, which enforces the size limit first).
    ///
    /// # Errors
    /// [`ProxmoxError::Net`] with [`NetError::Parse`] for invalid JSON,
    /// [`ProxmoxError::TooManyResources`] for oversized lists.
    pub fn from_json(body: &[u8]) -> Result<Self, ProxmoxError> {
        let env: Envelope = serde_json::from_slice(body).map_err(|e| {
            ProxmoxError::Net(NetError::Parse {
                host: "proxmox".into(),
                line: e.line(),
                column: e.column(),
            })
        })?;
        Self::from_raw(env.data)
    }

    /// Health of one storage. Storage on a node that is not online is
    /// `Unknown` (the node itself is the problem); on an online node it
    /// warns when unavailable or at or above [`HIGH_USAGE`].
    #[must_use]
    pub fn storage_health(&self, s: &Storage) -> Health {
        let online = self
            .nodes
            .iter()
            .any(|n| n.name == s.node && n.state == NodeState::Online);
        if !online {
            Health::Unknown
        } else if !s.available {
            Health::Warn
        } else {
            s.usage.map_or(Health::Ok, Usage::health)
        }
    }

    /// Storage that needs attention ([`Self::storage_health`] is `Warn`),
    /// in node then name order.
    pub fn storage_problems(&self) -> impl Iterator<Item = &Storage> {
        self.storage
            .iter()
            .filter(|s| self.storage_health(s) == Health::Warn)
    }

    /// Guests on `node`, in VMID order.
    pub fn guests_on<'a>(&'a self, node: &'a str) -> impl Iterator<Item = &'a Guest> + 'a {
        self.guests.iter().filter(move |g| g.node == node)
    }

    /// The HOME-screen summary.
    #[must_use]
    pub fn area(&self) -> AreaStatus {
        if self.nodes.is_empty() {
            return AreaStatus::new(LABEL, Health::Unknown, "?", "no nodes reported");
        }
        let online: Vec<&Node> = self
            .nodes
            .iter()
            .filter(|n| n.state == NodeState::Online)
            .collect();
        let mut problems: Vec<String> = Vec::new();
        for n in &self.nodes {
            match n.state {
                NodeState::Offline => problems.push(format!("{} offline", n.name)),
                NodeState::Unknown => problems.push(format!("{} status unknown", n.name)),
                NodeState::Online => {
                    if let Some(m) = n.mem.filter(|m| m.health() != Health::Ok) {
                        problems.push(format!("{} mem {:.0}%", n.name, m.fraction() * 100.0));
                    }
                    if let Some(d) = n.disk.filter(|d| d.health() != Health::Ok) {
                        problems.push(format!("{} root {:.0}%", n.name, d.fraction() * 100.0));
                    }
                }
            }
        }
        for s in self.storage_problems() {
            problems.push(match s.usage {
                _ if !s.available => format!("{} on {} unavailable", s.name, s.node),
                Some(u) => format!("{} on {} {:.0}%", s.name, s.node, u.fraction() * 100.0),
                None => format!("{} on {}", s.name, s.node),
            });
        }

        let health = if online.is_empty() {
            Health::Crit
        } else if problems.is_empty() {
            Health::Ok
        } else {
            Health::Warn
        };

        let metric = format!("{}/{}", online.len(), self.nodes.len());
        let cpus: Vec<f64> = online.iter().filter_map(|n| n.cpu).collect();
        let (mem_used, mem_total) = online
            .iter()
            .filter_map(|n| n.mem)
            .fold((0.0, 0.0), |(u, t), m| (u + m.used, t + m.total));
        let mut summary = Vec::new();
        if !cpus.is_empty() {
            let len = f64::from(u32::try_from(cpus.len()).unwrap_or(u32::MAX));
            summary.push(format!(
                "cpu {:.0}%",
                cpus.iter().sum::<f64>() / len * 100.0
            ));
        }
        if mem_total > 0.0 {
            summary.push(format!("mem {:.0}%", mem_used / mem_total * 100.0));
        }

        let running = self
            .guests
            .iter()
            .filter(|g| g.state == GuestState::Running)
            .count();
        problems.push(format!("{running}/{} guests running", self.guests.len()));

        AreaStatus::new(LABEL, health, metric, summary.join("  ")).with_details(problems)
    }
}

/// The HOME-screen entry when Proxmox couldn't be read: always `Unknown`,
/// with a short reason and the safe error text as detail.
#[must_use]
pub fn area_from_error(err: &ProxmoxError) -> AreaStatus {
    let summary = match err {
        ProxmoxError::Net(NetError::Status {
            status: 401 | 403, ..
        }) => "auth failed: check token and PVEAuditor role",
        ProxmoxError::Net(NetError::Timeout { .. } | NetError::Connect { .. }) => "unreachable",
        ProxmoxError::Net(NetError::Tls { .. } | NetError::PinMismatch { .. }) => "TLS problem",
        ProxmoxError::Net(NetError::Parse { .. }) | ProxmoxError::TooManyResources => {
            "unexpected response"
        }
        ProxmoxError::Net(_) | ProxmoxError::BadUrl => "request failed",
    };
    AreaStatus::new(LABEL, Health::Unknown, "?", summary).with_details([err.to_string()])
}

/// Read the cluster resources through `client` (built for `source.tls`).
///
/// # Errors
/// Any [`ProxmoxError`]; turn it into a screen entry with
/// [`area_from_error`].
pub fn fetch(
    client: &Client,
    source: &ProxmoxSource,
    token_secret: &SecretString,
) -> Result<ProxmoxStatus, ProxmoxError> {
    let url = source
        .url
        .join(RESOURCES_PATH)
        .map_err(|_| ProxmoxError::BadUrl)?;
    // "PVEAPIToken=<token_id>=" then the secret. token_id is validated by
    // config (no spaces, CR/LF or '='), so it cannot break the header.
    let prefix = Zeroizing::new(format!("PVEAPIToken={}=", source.token_id));
    let env: Envelope = client.get_json(
        &url,
        Some(SecretHeader::new("Authorization", &prefix, token_secret)),
    )?;
    ProxmoxStatus::from_raw(env.data)
}

/// The API token's own privileges (`/access/permissions`).
pub const PERMISSIONS_PATH: &str = "/api2/json/access/permissions";

#[derive(Debug, Deserialize)]
struct PermissionsEnvelope {
    data: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
}

/// Every privilege the token holds on any path (setup warns when one is
/// more than `*.Audit`).
///
/// # Errors
/// Any [`ProxmoxError`].
pub fn permissions(
    client: &Client,
    source: &ProxmoxSource,
    token_secret: &SecretString,
) -> Result<std::collections::BTreeSet<String>, ProxmoxError> {
    let url = source
        .url
        .join(PERMISSIONS_PATH)
        .map_err(|_| ProxmoxError::BadUrl)?;
    let prefix = Zeroizing::new(format!("PVEAPIToken={}=", source.token_id));
    let env: PermissionsEnvelope = client.get_json(
        &url,
        Some(SecretHeader::new("Authorization", &prefix, token_secret)),
    )?;
    Ok(env
        .data
        .into_values()
        // Each value is the privilege's propagate flag, not whether it is
        // granted: 0 means granted on that path only. Every key counts.
        .flat_map(BTreeMap::into_keys)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/proxmox/cluster-resources.json");

    #[test]
    fn fixture_maps_nodes_guests_and_storage() {
        let s = ProxmoxStatus::from_json(FIXTURE).unwrap();
        assert_eq!(
            s.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["pve-01", "pve-02", "pve-03", "pve-04"]
        );
        assert_eq!(s.nodes[1].state, NodeState::Offline);
        // The template (vmid 9000) is skipped.
        assert!(s.guests.iter().all(|g| g.vmid != 9000));
        assert_eq!(s.guests.first().unwrap().vmid, 100);
        assert!(s.storage.iter().any(|st| st.name == "local-lvm"));
    }

    #[test]
    fn fixture_area_warns_on_offline_node_and_high_usage() {
        let a = ProxmoxStatus::from_json(FIXTURE).unwrap().area();
        assert_eq!(a.label, LABEL);
        assert_eq!(a.health, Health::Warn);
        assert_eq!(a.metric, "3/4");
        assert!(a.summary.starts_with("cpu "), "{}", a.summary);
        assert!(
            a.details.iter().any(|d| d == "pve-02 offline"),
            "{:?}",
            a.details
        );
        assert!(
            a.details
                .iter()
                .any(|d| d.contains("local-lvm on pve-03 9")),
            "{:?}",
            a.details
        );
        assert!(a.details.last().unwrap().ends_with("guests running"));
    }

    #[test]
    fn all_nodes_offline_is_critical_and_no_nodes_is_unknown() {
        let offline = br#"{"data":[{"type":"node","node":"a","status":"offline"}]}"#;
        assert_eq!(
            ProxmoxStatus::from_json(offline).unwrap().area().health,
            Health::Crit
        );
        let empty = br#"{"data":[]}"#;
        assert_eq!(
            ProxmoxStatus::from_json(empty).unwrap().area().health,
            Health::Unknown
        );
    }

    #[test]
    fn healthy_cluster_is_ok() {
        let body = br#"{"data":[
            {"type":"node","node":"a","status":"online","cpu":0.2,"mem":1,"maxmem":4,"disk":1,"maxdisk":10},
            {"type":"node","node":"b","status":"online","cpu":0.4,"mem":2,"maxmem":4,"disk":1,"maxdisk":10}
        ]}"#;
        let a = ProxmoxStatus::from_json(body).unwrap().area();
        assert_eq!(
            (a.health, a.metric.as_str(), a.summary.as_str()),
            (Health::Ok, "2/2", "cpu 30%  mem 38%")
        );
    }

    #[test]
    fn node_and_storage_health_follow_the_home_rules() {
        let s = ProxmoxStatus::from_json(FIXTURE).unwrap();
        let by_name = |n: &str| s.nodes.iter().find(|x| x.name == n).unwrap().health();
        assert_eq!(by_name("pve-01"), Health::Ok);
        assert_eq!(by_name("pve-02"), Health::Crit);
        let problems: Vec<&str> = s.storage_problems().map(|x| x.name.as_str()).collect();
        assert_eq!(problems, ["local-lvm"]);
        assert_eq!(s.guests_on("pve-03").count(), 2);
        assert_eq!(s.guests_on("nope").count(), 0);
    }

    #[test]
    fn unavailable_storage_warns_only_on_an_online_node() {
        let body = br#"{"data":[
            {"type":"node","node":"a","status":"online","mem":1,"maxmem":4},
            {"type":"node","node":"b","status":"offline"},
            {"type":"storage","storage":"nfs","node":"a","status":"unavailable"},
            {"type":"storage","storage":"nfs","node":"b","status":"unknown"}
        ]}"#;
        let s = ProxmoxStatus::from_json(body).unwrap();
        assert_eq!(s.storage_health(&s.storage[0]), Health::Warn);
        assert_eq!(s.storage_health(&s.storage[1]), Health::Unknown);
        let a = s.area();
        assert!(
            a.details.iter().any(|d| d == "nfs on a unavailable"),
            "{:?}",
            a.details
        );
        assert!(
            !a.details.iter().any(|d| d.starts_with("nfs on b")),
            "{:?}",
            a.details
        );
    }

    #[test]
    fn out_of_range_and_non_finite_numbers_are_dropped_not_trusted() {
        let body = br#"{"data":[{"type":"node","node":"a","status":"online",
            "cpu":7.5,"mem":9,"maxmem":4,"disk":-1,"maxdisk":10,"uptime":-5}]}"#;
        let n = &ProxmoxStatus::from_json(body).unwrap().nodes[0];
        assert_eq!((n.cpu, n.mem, n.disk, n.uptime), (None, None, None, None));
    }

    #[test]
    fn names_are_stripped_of_control_characters_and_capped() {
        let long = "x".repeat(500);
        let body = format!(
            r#"{{"data":[{{"type":"node","node":"evil\u001b[2Jname","status":"online"}},
                        {{"type":"node","node":"{long}","status":"online"}}]}}"#
        );
        let s = ProxmoxStatus::from_json(body.as_bytes()).unwrap();
        assert!(s.nodes.iter().any(|n| n.name == "evil[2Jname"));
        assert!(s.nodes.iter().all(|n| n.name.chars().count() <= MAX_NAME));
    }

    #[test]
    fn too_many_resources_is_an_error() {
        let one = r#"{"type":"node","node":"n","status":"online"}"#;
        let body = format!(r#"{{"data":[{}]}}"#, vec![one; MAX_ENTRIES + 1].join(","));
        assert_eq!(
            ProxmoxStatus::from_json(body.as_bytes()),
            Err(ProxmoxError::TooManyResources)
        );
    }

    #[test]
    fn errors_become_unknown_areas_with_a_short_reason() {
        let auth = ProxmoxError::Net(NetError::Status {
            host: "pve".into(),
            status: 401,
        });
        let a = area_from_error(&auth);
        assert_eq!(a.health, Health::Unknown);
        assert!(a.summary.starts_with("auth failed"));
        let timeout = ProxmoxError::Net(NetError::Timeout { host: "pve".into() });
        assert_eq!(area_from_error(&timeout).summary, "unreachable");
    }

    mod fuzz {
        //! Arbitrary server data never panics, and nothing out of range
        //! survives validation.
        use super::*;
        use proptest::prelude::*;

        fn any_f64() -> impl Strategy<Value = Option<f64>> {
            prop_oneof![
                Just(None),
                any::<f64>().prop_map(Some),
                (-2.0f64..3.0).prop_map(Some),
                Just(Some(f64::NAN)),
                Just(Some(f64::INFINITY)),
            ]
        }

        fn raw() -> impl Strategy<Value = RawResource> {
            (
                prop::sample::select(vec!["node", "qemu", "lxc", "storage", "pool", ""]),
                prop::option::of("\\PC{0,80}"),
                prop::option::of(prop::sample::select(vec![
                    "online",
                    "offline",
                    "running",
                    "stopped",
                    "paused",
                    "available",
                    "??",
                ])),
                prop::option::of(any::<u64>()),
                (
                    any_f64(),
                    any_f64(),
                    any_f64(),
                    any_f64(),
                    any_f64(),
                    any_f64(),
                ),
                prop::option::of(any::<u8>()),
            )
                .prop_map(
                    |(
                        kind,
                        name,
                        status,
                        vmid,
                        (cpu, mem, maxmem, disk, maxdisk, up),
                        template,
                    )| {
                        RawResource {
                            kind: kind.into(),
                            node: name.clone(),
                            name: name.clone(),
                            storage: name,
                            status: status.map(Into::into),
                            vmid,
                            cpu,
                            mem,
                            maxmem,
                            disk,
                            maxdisk,
                            uptime: up,
                            template,
                        }
                    },
                )
        }

        proptest! {
            #[test]
            fn arbitrary_resources_validate_and_summarize(list in prop::collection::vec(raw(), 0..40)) {
                let s = ProxmoxStatus::from_raw(list).unwrap();
                for n in &s.nodes {
                    prop_assert!(n.cpu.is_none_or(|c| (0.0..=1.0).contains(&c)));
                    prop_assert!(n.mem.is_none_or(|m| (0.0..=1.0).contains(&m.fraction())));
                    prop_assert!(n.name.chars().count() <= MAX_NAME);
                    prop_assert!(!n.name.chars().any(char::is_control));
                }
                let a = s.area();
                prop_assert!(!a.summary.contains("NaN") && !a.summary.contains("inf"));
                // The PROXMOX screen colours nodes and storage with these
                // rules; HOME must never be green while one of them is not.
                let screen_ok = s.nodes.iter().all(|n| n.health() == Health::Ok)
                    && s.storage_problems().next().is_none();
                if a.health == Health::Ok {
                    prop_assert!(screen_ok);
                }
                if !s.nodes.is_empty() && screen_ok {
                    prop_assert_eq!(a.health, Health::Ok);
                }
            }

            #[test]
            fn arbitrary_bytes_never_panic(body in prop::collection::vec(any::<u8>(), 0..512)) {
                let _ = ProxmoxStatus::from_json(&body);
            }
        }
    }
}
