//! Demo data for previews, snapshot tests and running without any sources.
//! Not used once real adapters feed the snapshot.

use std::net::Ipv4Addr;
use std::time::Duration;

use pocketops_core::adapters::alertmanager::{Alert, Alerts, Severity};
use pocketops_core::adapters::prometheus::{self, QueryValue};
use pocketops_core::adapters::proxmox::{
    Guest, GuestKind, GuestState, Node, NodeState, ProxmoxStatus, Storage, Usage,
};
use pocketops_core::adapters::uptime_kuma::{KumaStatus, Monitor, MonitorState};
use pocketops_core::config::QueryRow;
use pocketops_core::console::term::Term;
use pocketops_core::model::{AreaStatus, Health, Snapshot};
use pocketops_core::portcheck::Ipv4Net;
use pocketops_core::portcheck::expected::Expected;
use pocketops_core::portcheck::iface::{Addr, Link};
use pocketops_core::portcheck::lldp::Neighbor;
use pocketops_core::portcheck::observe::Observed;
use pocketops_core::portcheck::probe::Outcome;
use pocketops_core::portcheck::verdict::{self, Report};
use pocketops_core::setup::wizard::Question;

use crate::screens::setup::Editor;

/// A lab with problems at every health level.
#[must_use]
pub fn problems() -> Snapshot {
    Snapshot {
        areas: vec![
            AreaStatus::new("ALERTS", Health::Warn, "2", "firing")
                .with_details(["HostHighCpu pve-01", "CertExpiring vault-2"]),
            AreaStatus::new("PROXMOX", Health::Ok, "4/4", "cpu 31%"),
            AreaStatus::new("K3S", Health::Warn, "3/3", "2 pods !Run")
                .with_details(["grafana-7d9f CrashLoop", "loki-0 Pending"]),
            AreaStatus::new("VAULT", Health::Ok, "OK", "leader vault-1"),
            // Deliberately long summary: exercises truncation.
            AreaStatus::new("KUMA", Health::Crit, "47/48", "backup-nas down hard")
                .with_details([
                    "backup-nas: DOWN",
                    "https://nas.lan:5001",
                    "47/48 monitors up",
                ])
                .with_since(Duration::from_mins(12)),
        ],
    }
}

/// The same lab with everything healthy.
#[must_use]
pub fn healthy() -> Snapshot {
    Snapshot {
        areas: vec![
            AreaStatus::new("ALERTS", Health::Ok, "0", "none firing"),
            AreaStatus::new("PROXMOX", Health::Ok, "4/4", "cpu 31%"),
            AreaStatus::new("K3S", Health::Ok, "3/3", "all Ready"),
            AreaStatus::new("VAULT", Health::Ok, "OK", "leader vault-1"),
            AreaStatus::new("KUMA", Health::Ok, "48/48", "all up"),
        ],
    }
}

/// A large lab: `n` areas, all healthy except the last, which is critical.
/// Checks that problems are never hidden by overflow.
#[must_use]
pub fn many(n: usize) -> Snapshot {
    let mut areas: Vec<AreaStatus> = (0..n)
        .map(|i| AreaStatus::new(format!("AREA{i}"), Health::Ok, "OK", "fine"))
        .collect();
    if let Some(last) = areas.last_mut() {
        *last = AreaStatus::new(format!("AREA{}", n - 1), Health::Crit, "0/1", "down")
            .with_details(["the hidden problem"]);
    }
    Snapshot { areas }
}

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

fn usage(used_gib: f64, total_gib: f64) -> Usage {
    Usage {
        used: used_gib * GIB,
        total: total_gib * GIB,
    }
}

fn node(name: &str, cpu: f64, mem: (f64, f64), disk: (f64, f64)) -> Node {
    Node {
        name: name.to_owned(),
        state: NodeState::Online,
        cpu: Some(cpu),
        mem: Some(usage(mem.0, mem.1)),
        disk: Some(usage(disk.0, disk.1)),
        uptime: Some(Duration::from_hours(24 * 7)),
    }
}

fn guest(vmid: u64, name: &str, node: &str, kind: GuestKind, state: GuestState) -> Guest {
    let running = state == GuestState::Running;
    Guest {
        vmid,
        name: name.to_owned(),
        node: node.to_owned(),
        kind,
        state,
        cpu: running.then_some(0.04 + f64::from(u32::try_from(vmid % 7).unwrap_or(0)) * 0.03),
        mem: running.then(|| usage(1.5, 4.0)),
    }
}

/// A four-node cluster with problems: one node offline, one storage at 93%,
/// a node with a long name and a node with missing numbers (the same shape
/// as the core test fixture).
#[must_use]
pub fn proxmox() -> ProxmoxStatus {
    use GuestKind::{Container, Vm};
    use GuestState::{Paused, Running, Stopped};
    let mut flaky = node("pve-04-with-a-long-name", 0.144, (11.0, 20.0), (12.0, 56.0));
    flaky.cpu = None;
    ProxmoxStatus {
        nodes: vec![
            node("pve-01", 0.312, (41.0, 62.5), (20.0, 93.1)),
            Node {
                name: "pve-02".into(),
                state: NodeState::Offline,
                cpu: None,
                mem: None,
                disk: None,
                uptime: None,
            },
            node("pve-03", 0.081, (11.3, 12.0), (9.0, 55.9)),
            flaky,
        ],
        guests: vec![
            guest(100, "gitlab", "pve-01", Vm, Running),
            guest(101, "authentik", "pve-01", Vm, Running),
            guest(102, "vault-1", "pve-01", Vm, Running),
            guest(
                103,
                "windows-test-vm-with-a-long-name",
                "pve-01",
                Vm,
                Stopped,
            ),
            guest(104, "backup-proxy", "pve-01", Vm, Paused),
            guest(200, "ghost", "pve-03", Container, Running),
            guest(201, "mealie", "pve-03", Container, Stopped),
        ],
        storage: vec![
            Storage {
                name: "local".into(),
                node: "pve-01".into(),
                usage: Some(usage(30.0, 93.1)),
                available: true,
            },
            Storage {
                name: "local-lvm".into(),
                node: "pve-03".into(),
                usage: Some(usage(52.0, 55.9)),
                available: true,
            },
            Storage {
                name: "nas-backup".into(),
                node: "pve-01".into(),
                usage: None,
                available: false,
            },
        ],
    }
}

/// A healthy four-node cluster.
#[must_use]
pub fn proxmox_healthy() -> ProxmoxStatus {
    ProxmoxStatus {
        nodes: (1..=4)
            .map(|i| {
                node(
                    &format!("pve-0{i}"),
                    0.1 * f64::from(i),
                    (8.0 * f64::from(i), 64.0),
                    (10.0, 93.1),
                )
            })
            .collect(),
        guests: Vec::new(),
        storage: Vec::new(),
    }
}

/// A large cluster: `nodes` healthy nodes except one critical node near the
/// end, and `guests` running guests on the first node. Checks scrolling and
/// that hidden problems are flagged.
#[must_use]
pub fn proxmox_many(nodes: usize, guests: u64) -> ProxmoxStatus {
    let mut list: Vec<Node> = (0..nodes)
        .map(|i| node(&format!("pve-{i:02}"), 0.2, (10.0, 64.0), (10.0, 93.1)))
        .collect();
    if let Some(n) = list.iter_mut().rev().nth(1) {
        n.state = NodeState::Offline;
    }
    ProxmoxStatus {
        guests: (0..guests)
            .map(|i| {
                guest(
                    100 + i,
                    &format!("svc-{i}"),
                    "pve-00",
                    GuestKind::Container,
                    GuestState::Running,
                )
            })
            .collect(),
        nodes: list,
        storage: Vec::new(),
    }
}

/// The "now" the alert samples are relative to (Unix seconds).
pub const ALERTS_NOW: i64 = 1_794_936_244;

fn alert(name: &str, severity: Severity, mins_ago: Option<i64>, summary: Option<&str>) -> Alert {
    Alert {
        name: name.to_owned(),
        severity,
        summary: summary.map(str::to_owned),
        starts_at: mins_ago.map(|m| ALERTS_NOW - m * 60),
    }
}

/// Firing alerts like a fresh K3s cluster's, in adapter order (worst first,
/// then newest first): criticals, warnings, one without a start time, a
/// long name, and the always-firing `Watchdog`.
#[must_use]
pub fn alerts() -> Alerts {
    use Severity::{Critical, Info, Warning};
    Alerts {
        alerts: vec![
            alert(
                "TargetDown",
                Critical,
                Some(7),
                Some(
                    "100% of the kube-proxy/kube-proxy targets in kube-system namespace are down.",
                ),
            ),
            alert(
                "KubeSchedulerDown",
                Critical,
                Some(3 * 60),
                Some("KubeScheduler has disappeared from Prometheus target discovery."),
            ),
            alert(
                "KubeControllerManagerDown",
                Critical,
                Some(26 * 60),
                Some("KubeControllerManager has disappeared from Prometheus target discovery."),
            ),
            alert(
                "AlertmanagerFailedToSendAlerts",
                Warning,
                Some(45),
                Some("Alertmanager failed to send 100% of notifications to webhook."),
            ),
            alert(
                "KubePersistentVolumeFillingUpOnTheMonitoringNamespaceVolumes",
                Warning,
                Some(2 * 24 * 60),
                None,
            ),
            alert("NodeClockNotSynchronising", Warning, None, None),
            alert(
                "Watchdog",
                Info,
                Some(9 * 24 * 60),
                Some(
                    "An alert that should always be firing to certify that Alertmanager is working properly.",
                ),
            ),
        ],
    }
}

/// Only the always-firing `Watchdog`: nothing raises HOME.
#[must_use]
pub fn alerts_quiet() -> Alerts {
    let mut a = alerts();
    a.alerts.retain(|a| a.severity == Severity::Info);
    a
}

/// `n` warnings then one critical at the end of the list, the worst order
/// for a small screen: checks the hidden critical still colours the
/// "more below" line. (The adapter would sort it first; this is a stress
/// case for the screen, not a realistic order.)
#[must_use]
pub fn alerts_many(n: usize) -> Alerts {
    let mut alerts: Vec<Alert> = (0..n)
        .map(|i| {
            let mins = i64::try_from(i).unwrap_or(0) * 13;
            alert(&format!("Warning{i}"), Severity::Warning, Some(mins), None)
        })
        .collect();
    alerts.push(alert("HiddenCritical", Severity::Critical, Some(1), None));
    Alerts { alerts }
}

fn k8s_row(label: &str, value: Option<f64>, f: impl FnOnce(QueryRow) -> QueryRow) -> AreaStatus {
    let row = f(QueryRow {
        label: label.to_owned(),
        source: "prom".to_owned(),
        query: "-".to_owned(),
        ..QueryRow::default()
    });
    // `None`: the query returned no series (e.g. the exporter isn't installed).
    let result = Ok(value.map_or(QueryValue::Vector(Vec::new()), QueryValue::Scalar));
    prometheus::row_area(&row, &result)
}

/// The example config's K8S rows with problems: one node short, pods not
/// running, a certificate close to expiry, a query with no data and an
/// informational row.
#[must_use]
pub fn k8s() -> Vec<AreaStatus> {
    vec![
        k8s_row("NODES", Some(2.0), |r| QueryRow { of: Some(3), ..r }),
        k8s_row("PODS", Some(4.0), |r| QueryRow {
            warn_above: Some(0.0),
            ..r
        }),
        k8s_row("CERTS", Some(2.4), |r| QueryRow {
            warn_below: Some(14.0),
            crit_below: Some(3.0),
            ..r
        }),
        k8s_row("PVC", None, |r| r),
        k8s_row("RESTART", Some(12.0), |r| r),
    ]
}

/// The same rows, all healthy.
#[must_use]
pub fn k8s_healthy() -> Vec<AreaStatus> {
    vec![
        k8s_row("NODES", Some(3.0), |r| QueryRow { of: Some(3), ..r }),
        k8s_row("PODS", Some(0.0), |r| QueryRow {
            warn_above: Some(0.0),
            ..r
        }),
        k8s_row("CERTS", Some(61.0), |r| QueryRow {
            warn_below: Some(14.0),
            crit_below: Some(3.0),
            ..r
        }),
    ]
}

/// `n` healthy rows with a critical one last, to check overflow.
#[must_use]
pub fn k8s_many(n: usize) -> Vec<AreaStatus> {
    let mut rows: Vec<AreaStatus> = (0..n)
        .map(|i| {
            k8s_row(&format!("ROW{i}"), Some(1.0), |r| QueryRow {
                of: Some(1),
                ..r
            })
        })
        .collect();
    rows.push(k8s_row("LAST", Some(0.0), |r| QueryRow {
        of: Some(1),
        ..r
    }));
    rows
}

fn ports_map() -> Expected {
    Expected::from_yaml(include_str!("../../../examples/config/ports.yaml")).unwrap_or_else(|_| {
        Expected {
            version: 1,
            vlans: Vec::new(),
            ports: Vec::new(),
        }
    })
}

/// A check on `port` of the example map's `switch-03` that got `ip`/24.
fn seen(port: &str, ip: [u8; 4], reach: Vec<Outcome>) -> Observed {
    Observed {
        interface: "eth0".to_owned(),
        link: Ok(Some(Link {
            carrier: true,
            addrs: Ipv4Net::new(Ipv4Addr::from(ip), 24)
                .map(|net| Addr { net, dynamic: true })
                .into_iter()
                .collect(),
        })),
        gateway: Ok(Some(Ipv4Addr::new(ip[0], ip[1], ip[2], 1))),
        lldp: Ok(vec![Neighbor {
            interface: "eth0".to_owned(),
            switch: Some("switch-03".to_owned()),
            port_id: Some(port.to_owned()),
            port_descr: None,
            vlans: Vec::new(),
        }]),
        reach,
    }
}

/// The example map's `Port 4` with firewall problems: Vault doesn't
/// answer and the Proxmox UI, which should be blocked, is open.
#[must_use]
pub fn portcheck() -> Report {
    use Outcome::{Open, Timeout};
    verdict::evaluate(
        &seen("Port 4", [198, 51, 100, 57], vec![Open, Timeout, Open]),
        Some(&ports_map()),
    )
}

/// `Port 4` handing out a Management address instead of Services.
#[must_use]
pub fn portcheck_wrong_vlan() -> Report {
    verdict::evaluate(&seen("Port 4", [192, 0, 2, 77], vec![]), Some(&ports_map()))
}

/// `Port 4` exactly as expected.
#[must_use]
pub fn portcheck_ok() -> Report {
    use Outcome::{Open, Timeout};
    verdict::evaluate(
        &seen("Port 4", [198, 51, 100, 57], vec![Open, Open, Timeout]),
        Some(&ports_map()),
    )
}

/// A check with no expected map: everything informational.
#[must_use]
pub fn portcheck_no_map() -> Report {
    verdict::evaluate(&seen("Port 4", [198, 51, 100, 57], vec![]), None)
}

/// A check whose expected map couldn't be used.
#[must_use]
pub fn portcheck_map_problem() -> Report {
    portcheck_no_map().with_map_problem(
        "the expected map has 1 problem(s): VLAN 20: gateway 203.0.113.1 must be a host inside 198.51.100.0/24",
    )
}

/// A recovery session on a node whose network is down: the end of boot, a
/// login and a shell, fed through the real terminal.
#[must_use]
pub fn console_term() -> Term {
    let mut t = Term::new();
    let session = concat!(
        "[  OK  ] Started systemd-networkd.service - Network Configuration.\r\n",
        "[FAILED] Failed to start networking.service - Raise network interfaces.\r\n",
        "See 'systemctl status networking.service' for details.\r\n",
        "[  OK  ] Reached target multi-user.target - Multi-User System.\r\n",
        "\r\n",
        "Debian GNU/Linux 12 node-03 ttyS0\r\n",
        "\r\n",
        "node-03 login: admin\r\n",
        "Password: \r\n",
        "Linux node-03 6.8.12-4-pve #1 SMP PREEMPT_DYNAMIC x86_64\r\n",
        "Last login: Mon Nov 16 21:04:11 2026 on ttyS0\r\n",
        "admin@node-03:~$ ip -br addr\r\n",
        "lo               UNKNOWN        127.0.0.1/8 ::1/128\r\n",
        "enp1s0           UP             \r\n",
        "vmbr0            DOWN           \r\n",
        "admin@node-03:~$ ip link show enp1s0 | head -1\r\n",
        "2: enp1s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT\r\n",
        "admin@node-03:~$ \x1b[7m sudo dhclient -v vmbr0 \x1b[0m  # pending\r\n",
        "admin@node-03:~$ sudo ip link set vmbr0 up",
    );
    t.feed(session.as_bytes());
    t
}

/// A long boot log (scrollback to page through) ending at a prompt typed
/// past column 53, so the zoomed window shows the right half.
#[must_use]
pub fn console_term_long() -> Term {
    let mut t = Term::new();
    for i in 0..60 {
        t.feed(
            format!(
                "[  {:>3}.{:06}] boot message number {i}\r\n",
                i / 4,
                i * 1234
            )
            .as_bytes(),
        );
    }
    t.feed(b"switch-03# show interfaces status | include connected | exclude Po1");
    t
}

fn question(title: &str, body: &[&str], kind: pocketops_core::setup::wizard::Ask) -> Question {
    Question {
        title: title.to_owned(),
        body: body.iter().map(|s| (*s).to_owned()).collect(),
        kind,
        error: None,
        warning: None,
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn typed(text: &str, masked: bool, reveal: bool) -> Editor {
    use pocketops_core::console::keys::Key;
    let mut e = Editor::new(masked);
    for c in text.chars() {
        e.on(Key::Char(c));
    }
    if reveal {
        e.on(Key::Tab);
    }
    e
}

/// Setup wizard screens, as the wizard asks them: name, question, the
/// field's text and the cursor.
#[must_use]
#[allow(clippy::too_many_lines)] // one entry per screen reads best as a table
pub fn setup() -> Vec<(&'static str, Question, Editor, usize)> {
    use pocketops_core::setup::wizard::Ask;
    let kinds = strings(&[
        "Proxmox",
        "Uptime Kuma",
        "Prometheus",
        "Prometheus via Grafana",
        "Alertmanager",
        "Alertmanager via Grafana",
    ]);
    let none = || Editor::new(false);
    vec![
        (
            "welcome",
            question(
                "Set up pocketops",
                &[
                    "pocketops shows your lab's status. It only reads: it can't change anything.",
                    "You'll need a read-only token for each service you add.",
                ],
                Ask::Confirm { default: true },
            ),
            none(),
            0,
        ),
        (
            "sources",
            question(
                "Which do you run?",
                &["Pick any; none is fine (PORTCHECK and CONSOLE need no source)."],
                Ask::MultiChoose {
                    options: kinds,
                    selected: vec![true, false, false, true, false, true],
                },
            ),
            none(),
            3,
        ),
        (
            "url-error",
            Question {
                error: Some("include https:// at the start".into()),
                ..question(
                    "pve URL",
                    &["For example https://pve.lan:8006"],
                    Ask::Text { default: None },
                )
            },
            typed("192.0.2.2:8006", false, false),
            0,
        ),
        (
            "token-hidden",
            question(
                "Token for pve",
                &["Proxmox: Datacenter → Permissions → API Tokens; give it PVEAuditor."],
                Ask::Secret,
            ),
            typed("8f1c2e3d-5a6b-4c7d-9e0f-1a2b3c4d5e6f", true, false),
            0,
        ),
        (
            "token-revealed",
            question(
                "Token for pve",
                &["Proxmox: Datacenter → Permissions → API Tokens; give it PVEAuditor."],
                Ask::Secret,
            ),
            typed("8f1c2e3d-5a6b-4c7d-9e0f-1a2b3c4d5e6f", true, true),
            0,
        ),
        (
            "testing",
            question(
                "Testing pve…",
                &[],
                Ask::Testing {
                    source: "pve".into(),
                },
            ),
            none(),
            0,
        ),
        (
            "result-warning",
            Question {
                warning: Some("this token can do more than read: VM.PowerMgmt, Sys.Modify. Give it only PVEAuditor.".into()),
                ..question(
                    "pve: connected",
                    &["3 nodes, 41 guests"],
                    Ask::Choose {
                        options: strings(&["continue", "edit this source"]),
                        default: 0,
                    },
                )
            },
            none(),
            0,
        ),
        (
            "fingerprint",
            question(
                "Does pve's certificate match?",
                &["Compare every character before you confirm."],
                Ask::Fingerprint {
                    fingerprint: [
                        "3A", "F1", "09", "C4", "7E", "22", "B8", "D0", "5C", "91", "AA", "13",
                        "6F", "E2", "48", "07", "BD", "34", "C9", "71", "0E", "8A", "F5", "26",
                        "D3", "4B", "92", "1C", "E7", "60", "AF", "58",
                    ]
                    .join(":"),
                    where_to_look: "Proxmox: Datacenter → node → System → Certificates → pve-ssl.pem → View Certificate (Fingerprint)".into(),
                },
            ),
            none(),
            0,
        ),
        (
            "console-device",
            question(
                "CONSOLE: which serial device?",
                &["Plug the adapter in first to see it listed."],
                Ask::Choose {
                    options: strings(&[
                        "/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_A10K3XYZ-if00-port0",
                        "/dev/ttyUSB0",
                        "type a path",
                    ]),
                    default: 0,
                },
            ),
            none(),
            0,
        ),
        (
            "passphrase",
            question(
                "Choose a passphrase",
                &[
                    "You type it each time pocketops starts. At least 8 characters.",
                    "A short PIN only stops casual access: prefer a passphrase.",
                ],
                Ask::NewPassphrase,
            ),
            typed("correct h", true, false),
            0,
        ),
        (
            "review",
            question(
                "Save this setup?",
                &[],
                Ask::Review {
                    lines: strings(&[
                        "pve: Proxmox https://pve.lan:8006/ (tested)",
                        "grafana: Prometheus via Grafana https://grafana.lan/ (untested)",
                        "am: Alertmanager via Grafana (tested)",
                        "console: /dev/ttyUSB0 at 115200 baud",
                        "unlock: pin (PIN or passphrase)",
                    ]),
                },
            ),
            none(),
            0,
        ),
        (
            "broken",
            question(
                "pocketops can't start with this setup",
                &["the config has 2 problem(s): screen `proxmox` needs a `proxmox` source; screen `console` needs a `console` section"],
                Ask::Choose {
                    options: strings(&["start over", "quit"]),
                    default: 0,
                },
            ),
            none(),
            0,
        ),
    ]
}

fn monitor(
    id: u64,
    name: &str,
    state: MonitorState,
    response_ms: Option<f64>,
    cert_days: Option<i32>,
) -> Monitor {
    Monitor {
        id,
        name: name.to_owned(),
        state,
        response_ms,
        cert_days,
        cert_valid: cert_days.map(|_| true),
        kind: Some(if cert_days.is_some() { "http" } else { "port" }.to_owned()),
        target: Some(if cert_days.is_some() {
            format!(
                "https://{}.home.example",
                name.to_lowercase().replace(' ', "-")
            )
        } else {
            "192.0.2.8:22".to_owned()
        }),
    }
}

/// Uptime Kuma with one monitor in each state that matters.
#[must_use]
pub fn kuma() -> KumaStatus {
    KumaStatus {
        monitors: vec![
            monitor(1, "Gitea", MonitorState::Up, Some(41.6), Some(75)),
            monitor(2, "backup-nas", MonitorState::Down, None, None),
            monitor(3, "Grafana", MonitorState::Up, Some(88.0), Some(9)),
            monitor(
                4,
                "Home Assistant",
                MonitorState::Pending,
                Some(1200.0),
                Some(40),
            ),
            monitor(5, "Vault", MonitorState::Up, Some(12.0), Some(300)),
            monitor(6, "Old NAS", MonitorState::Maintenance, None, None),
        ],
    }
}

/// Every monitor up, one in maintenance.
#[must_use]
pub fn kuma_all_up() -> KumaStatus {
    KumaStatus {
        monitors: vec![
            monitor(1, "Gitea", MonitorState::Up, Some(41.6), Some(75)),
            monitor(5, "Vault", MonitorState::Up, Some(12.0), Some(300)),
            monitor(6, "Old NAS", MonitorState::Maintenance, None, None),
        ],
    }
}

/// `n` monitors, every fifth one down.
#[must_use]
pub fn kuma_many(n: u64) -> KumaStatus {
    KumaStatus {
        monitors: (1..=n)
            .map(|i| {
                let state = if i % 5 == 0 {
                    MonitorState::Down
                } else {
                    MonitorState::Up
                };
                monitor(
                    i,
                    &format!("monitor {i:02}"),
                    state,
                    Some(20.0 + f64::from(u32::try_from(i).unwrap_or(0))),
                    Some(60),
                )
            })
            .collect(),
    }
}

/// HOME's tiles in the "problems" state of the approved spike: Kuma down,
/// two alerts firing (for previews and the render example).
#[must_use]
pub fn launcher_tiles() -> Vec<crate::screens::launcher::HomeTile<'static>> {
    use crate::screens::launcher::{HomeTile, icon_for};
    use pocketops_core::config::Screen;
    use pocketops_core::launcher::{Badge, Tile};
    let b = |health, count| Some(Badge { health, count });
    [
        (Tile::Screen(Screen::Proxmox), b(Health::Ok, None)),
        (Tile::Screen(Screen::Kuma), b(Health::Crit, Some(1))),
        (Tile::Screen(Screen::Alerts), b(Health::Warn, Some(2))),
        (Tile::Screen(Screen::K8s), b(Health::Ok, None)),
        (Tile::Screen(Screen::Portcheck), None),
        (Tile::Setup, None),
    ]
    .into_iter()
    .map(|(t, badge)| {
        let (icon, label) = icon_for(t);
        HomeTile { icon, label, badge }
    })
    .collect()
}
