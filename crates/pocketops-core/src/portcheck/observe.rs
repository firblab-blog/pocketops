//! One PORTCHECK run: read the interface, its default route and the LLDP
//! neighbour, then probe the reach list of the VLAN the address is in.
//! Every failure becomes a short, safe text; nothing here panics or quotes
//! tool output.

use std::net::{Ipv4Addr, SocketAddrV4};

use super::expected::Expected;
use super::iface::{self, Link};
use super::lldp::{self, Neighbor};
use super::probe::{self, Outcome};
use super::tools::{self, ToolError, Tools};

/// What one run saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// The wired interface checked.
    pub interface: String,
    /// Its state; `Ok(None)` when it doesn't exist.
    pub link: Result<Option<Link>, String>,
    /// Its default gateway.
    pub gateway: Result<Option<Ipv4Addr>, String>,
    /// LLDP neighbours on it.
    pub lldp: Result<Vec<Neighbor>, String>,
    /// Outcomes for the reach list of the VLAN the address is in, in list
    /// order; empty when nothing was probed.
    pub reach: Vec<Outcome>,
}

/// Linux interface names: 1-15 of `A-Za-z0-9_.-`, not starting with `-`
/// (the name is passed to `ip` and `lldpcli` as an argument).
#[must_use]
pub fn valid_interface(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn lldp_text(e: &ToolError) -> String {
    match e {
        ToolError::Missing(_) => "lldpd is not installed".to_owned(),
        ToolError::Failed { .. } => {
            "lldpd not running, or no access to its socket (group _lldpd)".to_owned()
        }
        other => other.to_string(),
    }
}

/// Run one check of `interface` against `expected`.
#[must_use]
pub fn observe(tools: &Tools, interface: &str, expected: Option<&Expected>) -> Observed {
    if !valid_interface(interface) {
        let refused = format!("invalid interface name `{interface}`");
        return Observed {
            interface: interface.to_owned(),
            link: Err(refused.clone()),
            gateway: Err(refused.clone()),
            lldp: Err(refused),
            reach: Vec::new(),
        };
    }
    let run = |program: &std::path::Path, args: &[&str]| {
        tools::run(program, args, tools::TIMEOUT, tools::MAX_OUTPUT)
    };

    let link = match run(&tools.ip, &["-j", "-4", "addr", "show", "dev", interface]) {
        // `ip … show dev X` fails only when X doesn't exist.
        Err(ToolError::Failed { .. }) => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(out) => iface::parse_addr(&out).map_err(|e| e.to_string()),
    };
    let gateway = run(
        &tools.ip,
        &["-j", "-4", "route", "show", "default", "dev", interface],
    )
    .map_err(|e| e.to_string())
    .and_then(|out| iface::parse_gateway(&out).map_err(|e| e.to_string()));
    let lldp = run(
        &tools.lldpcli,
        &[
            "-f",
            "json0",
            "show",
            "neighbors",
            "details",
            "ports",
            interface,
        ],
    )
    .map_err(|e| lldp_text(&e))
    .and_then(|out| lldp::parse(&out).map_err(|e| e.to_string()));

    let reach = match (&link, expected) {
        (Ok(Some(l)), Some(exp)) if l.carrier => l
            .addrs
            .first()
            .and_then(|a| exp.vlan_for(a.net.addr()))
            .map(|v| {
                let targets: Vec<SocketAddrV4> = v
                    .reach
                    .iter()
                    .map(|r| SocketAddrV4::new(r.host, r.port))
                    .collect();
                probe::all(&targets, Some(interface), probe::TIMEOUT)
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    };

    Observed {
        interface: interface.to_owned(),
        link,
        gateway,
        lldp,
        reach,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    /// A fake tool: a shell script that prints `out` and exits with `code`.
    ///
    /// The script is never opened for writing by this process. If it were,
    /// a process spawned by a parallel test at that moment would inherit the
    /// write handle until its exec, and running the script would fail with
    /// "text file busy" (ETXTBSY) on Linux. So the text goes to a side file
    /// and `/bin/cp` (another process, started by the one sanctioned runner)
    /// writes the script itself.
    fn fake(dir: &Path, name: &str, out: &str, code: i32) -> PathBuf {
        let path = dir.join(name);
        let text = dir.join(format!("{name}.txt"));
        let quoted = out.replace('\'', r"'\''");
        std::fs::write(
            &text,
            format!("#!/bin/sh\nprintf '%s' '{quoted}'\nexit {code}\n"),
        )
        .unwrap();
        crate::portcheck::tools::run(
            Path::new("/bin/cp"),
            &[text.to_str().unwrap(), path.to_str().unwrap()],
            std::time::Duration::from_secs(5),
            0,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn tmp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("pocketops-observe-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn reads_all_three_sources_through_the_tools() {
        let d = tmp("ok");
        let tools = Tools {
            ip: fake(
                &d,
                "ip",
                r#"[{"flags":["UP","LOWER_UP"],"addr_info":[{"family":"inet","local":"198.51.100.57","prefixlen":24,"dynamic":true}]}]"#,
                0,
            ),
            lldpcli: fake(
                &d,
                "lldpcli",
                r#"{"lldp":[{"interface":[{"name":"eth0","chassis":[{"name":[{"value":"switch-03"}]}],"port":[{"id":[{"value":"Port 4"}]}]}]}]}"#,
                0,
            ),
        };
        let o = observe(&tools, "eth0", None);
        assert!(o.link.unwrap().unwrap().carrier);
        // The fake `ip` prints addr JSON for the route call too: no gateway
        // field, so no gateway.
        assert_eq!(o.gateway, Ok(None));
        assert_eq!(o.lldp.unwrap()[0].switch.as_deref(), Some("switch-03"));
        assert_eq!(o.reach, Vec::<Outcome>::new());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn tool_failures_become_safe_texts() {
        let d = tmp("fail");
        let tools = Tools {
            ip: fake(&d, "ip", "Device \"eth0\" does not exist.", 1),
            lldpcli: fake(&d, "lldpcli", "secret-looking output", 1),
        };
        let o = observe(&tools, "eth0", None);
        assert_eq!(o.link, Ok(None));
        let lldp = o.lldp.unwrap_err();
        assert!(
            lldp.contains("lldpd not running") && !lldp.contains("secret"),
            "{lldp}"
        );
        let missing = Tools {
            lldpcli: d.join("absent"),
            ..tools
        };
        assert_eq!(
            observe(&missing, "eth0", None).lldp.unwrap_err(),
            "lldpd is not installed"
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn hostile_interface_names_never_reach_a_tool() {
        for bad in [
            "",
            "-h",
            "eth0 ; reboot",
            "a-very-long-interface-name",
            "eth/0",
        ] {
            assert!(!valid_interface(bad), "{bad}");
            let o = observe(&Tools::default(), bad, None);
            assert!(o.link.is_err() && o.lldp.is_err());
        }
        assert!(
            valid_interface("eth0")
                && valid_interface("enx00e04c680001")
                && valid_interface("eth0.20")
        );
    }
}
