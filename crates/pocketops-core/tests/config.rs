//! Config parsing and validation tests.
//!
//! Every example under `examples/config/` must load cleanly, and every
//! invalid fixture must fail with the specific error it was written for.

use pocketops_core::config::{Config, ConfigError, Layout, Screen, Source, Transport, Unlock};

fn load(yaml: &str) -> Result<Config, ConfigError> {
    Config::from_yaml(yaml)
}

/// Assert that loading fails and that one of the validation messages
/// contains `needle`.
fn assert_invalid(yaml: &str, needle: &str) {
    match load(yaml) {
        Ok(_) => panic!("expected validation error containing {needle:?}, config loaded"),
        Err(ConfigError::Invalid(problems)) => assert!(
            problems.iter().any(|p| p.contains(needle)),
            "no problem contains {needle:?}; got {problems:#?}"
        ),
        Err(other) => panic!("expected validation error containing {needle:?}, got {other}"),
    }
}

// ---------------------------------------------------------------------------
// Shipped examples
// ---------------------------------------------------------------------------

#[test]
fn example_minimal_proxmox_loads() {
    let cfg = load(include_str!(
        "../../../examples/config/minimal-proxmox.yaml"
    ))
    .unwrap();
    assert_eq!(cfg.unlock, Unlock::Pin);
    assert!(matches!(cfg.sources["pve"], Source::Proxmox(_)));
    assert_eq!(cfg.screens, vec![Screen::Home, Screen::Proxmox]);
}

#[test]
fn example_full_stack_loads() {
    let cfg = load(include_str!("../../../examples/config/full-stack.yaml")).unwrap();
    assert_eq!(cfg.sources.len(), 4);
    let Source::Prometheus(prom) = &cfg.sources["prom"] else {
        panic!("prom should be a prometheus source");
    };
    assert_eq!(
        prom.transport,
        Transport::GrafanaProxy {
            datasource_uid: "prometheus".into()
        }
    );
    assert_eq!(cfg.home.rows.len(), 1);
    assert_eq!(cfg.home.layout, Layout::Auto);
    let k8s: Vec<&str> = cfg.k8s.rows.iter().map(|r| r.label.as_str()).collect();
    assert_eq!(k8s, ["NODES", "PODS", "CERTS"]);
    assert_eq!(cfg.k8s.rows[1].warn_above, Some(0.0));
    assert_eq!(
        (cfg.k8s.rows[2].warn_below, cfg.k8s.rows[2].crit_below),
        (Some(14.0), Some(3.0))
    );
    assert!(cfg.portcheck.is_some());
}

#[test]
fn secret_names_are_collected_for_the_unlock_step() {
    let cfg = load(include_str!("../../../examples/config/full-stack.yaml")).unwrap();
    let names: Vec<&str> = cfg.secret_names().collect();
    assert_eq!(names, vec!["grafana", "kuma", "pve"]);
}

// ---------------------------------------------------------------------------
// Parse errors
// ---------------------------------------------------------------------------

#[test]
fn unknown_fields_are_rejected_to_catch_typos() {
    let err = load(include_str!("fixtures/unknown-field.yaml")).unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)), "got {err}");
}

#[test]
fn unknown_source_type_is_rejected() {
    let err = load(include_str!("fixtures/unknown-source-type.yaml")).unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)), "got {err}");
}

// ---------------------------------------------------------------------------
// Validation errors
// ---------------------------------------------------------------------------

#[test]
fn plain_http_urls_are_rejected() {
    assert_invalid(include_str!("fixtures/http-url.yaml"), "must use https");
}

#[test]
fn secrets_require_pin_unlock() {
    assert_invalid(
        include_str!("fixtures/secrets-without-pin.yaml"),
        "unlock: none",
    );
}

#[test]
fn malformed_secret_names_are_rejected() {
    assert_invalid(include_str!("fixtures/bad-secret-name.yaml"), "secret name");
}

#[test]
fn malformed_tls_pins_are_rejected() {
    assert_invalid(include_str!("fixtures/bad-tls-pin.yaml"), "pin_sha256");
}

#[test]
fn proxmox_token_ids_with_header_injection_are_rejected() {
    assert_invalid(include_str!("fixtures/bad-token-id.yaml"), "token_id");
}

#[test]
fn ca_file_and_pin_together_are_rejected() {
    assert_invalid(
        include_str!("fixtures/tls-ca-and-pin.yaml"),
        "at most one of tls.ca_file and tls.pin_sha256",
    );
}

#[test]
fn alertmanager_via_must_reference_a_prometheus_source() {
    assert_invalid(include_str!("fixtures/bad-via.yaml"), "via");
}

#[test]
fn alertmanager_via_needs_a_grafana_proxy_and_a_safe_uid() {
    let yaml = include_str!("fixtures/bad-alertmanager-via.yaml");
    for needle in [
        "must use `transport: grafana_proxy`",
        "datasource_uid is required with `via`",
        "datasource_uid must be 1-40 characters",
        "basic auth username must not contain `:`",
    ] {
        assert_invalid(yaml, needle);
    }
}

const KUMA_ONLY: &str = "unlock: pin\nsources:\n  kuma: { type: uptime_kuma, url: https://status.example.lan, api_key: { secret: kuma } }\n";

#[test]
fn a_screen_without_its_source_is_ignored_not_an_error() {
    // `screens` only orders HOME's icons now; icons follow the sources.
    let cfg = load(&format!("{KUMA_ONLY}screens: [home, proxmox]\n")).unwrap();
    let tiles = pocketops_core::launcher::tiles(&cfg);
    assert!(!tiles.contains(&pocketops_core::launcher::Tile::Screen(Screen::Proxmox)));
}

#[test]
fn duplicate_screens_are_ignored() {
    assert!(load(&format!("{KUMA_ONLY}screens: [home, home, kuma, kuma]\n")).is_ok());
}

#[test]
fn old_screens_list_only_orders() {
    use pocketops_core::launcher::{Tile, tiles};
    let cfg = load(&format!(
        "{KUMA_ONLY}screens: [home, alerts, proxmox]\nhome: {{ layout: tiles }}\n"
    ))
    .unwrap();
    let t = tiles(&cfg);
    assert!(t.contains(&Tile::Screen(Screen::Kuma)), "{t:?}");
    assert!(!t.contains(&Tile::Screen(Screen::Alerts)));
    assert!(!t.contains(&Tile::Screen(Screen::Proxmox)));
}

#[test]
fn no_screens_key_is_valid() {
    let cfg = load("unlock: none\nsources: {}\n").unwrap();
    assert_eq!(cfg.screens, Vec::<Screen>::new());
}

#[test]
fn to_yaml_omits_screens_and_layout_when_unset() {
    let yaml = load("unlock: none\nsources: {}\n")
        .unwrap()
        .to_yaml()
        .unwrap();
    assert!(
        !yaml.contains("screens") && !yaml.contains("layout"),
        "{yaml}"
    );
    // A layout from an old config is read but never written back.
    let yaml = load("unlock: none\nsources: {}\nhome: { layout: tiles }\n")
        .unwrap()
        .to_yaml()
        .unwrap();
    assert!(!yaml.contains("layout"), "{yaml}");
}

#[test]
fn home_rows_must_reference_a_prometheus_source() {
    assert_invalid(
        include_str!("fixtures/home-row-bad-source.yaml"),
        "home row",
    );
}

#[test]
fn k8s_row_limits_are_validated() {
    let yaml = include_str!("fixtures/k8s-row-bad-limits.yaml");
    for needle in [
        "k8s row `MIXED`: use only one of",
        "k8s row `ORDER`: `warn_above` must be less than",
        "k8s row `FLIP`: `warn_below` must be greater than",
        "k8s row `NAN`: limits must be finite",
        "k8s row `SRC`: source `nope`",
    ] {
        assert_invalid(yaml, needle);
    }
}

#[test]
fn example_ports_map_loads() {
    use pocketops_core::portcheck::expected::Expected;
    let e = Expected::from_yaml(include_str!("../../../examples/config/ports.yaml")).unwrap();
    assert_eq!(e.ports.len(), 2);
    assert_eq!(e.vlan(20).unwrap().reach.len(), 3);
    let cfg = load(include_str!("../../../examples/config/full-stack.yaml")).unwrap();
    assert_eq!(cfg.portcheck.unwrap().interface, "eth0");
}

#[test]
fn console_needs_its_section_a_serial_path_and_a_known_baud() {
    let cfg = load(include_str!("../../../examples/config/full-stack.yaml")).unwrap();
    assert_eq!(cfg.console.unwrap().baud, 115_200);
    let base = "unlock: none\nsources: {}\nscreens: [console]\n";
    // A `console` screen without the section is ignored (no Console icon).
    assert!(load(base).is_ok());
    for (device, needle) in [
        ("/etc/shadow", "not a serial device path"),
        ("/dev/ttyUSB", "not a serial device path"),
        ("/dev/sda", "not a serial device path"),
        ("/dev/serial/by-id/..", "not a serial device path"),
        ("/dev/serial/by-id/a/../../sda", "not a serial device path"),
    ] {
        assert_invalid(
            &format!("{base}console: {{ device: '{device}' }}\n"),
            needle,
        );
    }
    assert_invalid(
        &format!("{base}console: {{ device: /dev/ttyUSB0, baud: 12345 }}\n"),
        "unsupported baud rate 12345",
    );
    for ok in [
        "/dev/ttyUSB0",
        "/dev/ttyACM12",
        "/dev/ttyAMA0",
        "/dev/ttyS1",
        "/dev/serial/by-path/platform-3f980000.usb-usb-0:1.2:1.0-port0",
    ] {
        assert!(
            load(&format!(
                "{base}console: {{ device: '{ok}', baud: 9600 }}\n"
            ))
            .is_ok(),
            "{ok}"
        );
    }
}

#[test]
fn portcheck_interface_names_are_validated() {
    assert_invalid(
        "unlock: none\nsources: {}\nscreens: [portcheck]\nportcheck: { interface: 'eth0; reboot' }\n",
        "not a valid interface name",
    );
}

#[test]
fn all_problems_are_reported_at_once() {
    let Err(ConfigError::Invalid(problems)) = load(include_str!("fixtures/many-problems.yaml"))
    else {
        panic!("expected validation errors");
    };
    assert!(problems.len() >= 3, "got {problems:#?}");
}

#[test]
fn layout_defaults_to_auto_and_unknown_layouts_are_rejected() {
    let cfg = load(include_str!(
        "../../../examples/config/minimal-proxmox.yaml"
    ))
    .unwrap();
    assert_eq!(cfg.home.layout, Layout::Auto);
    let err = load(include_str!("fixtures/unknown-layout.yaml")).unwrap_err();
    assert!(
        matches!(&err, ConfigError::Parse(m) if m.contains("expected one of")),
        "got {err}"
    );
}

#[test]
fn layout_cycle_visits_every_layout_and_wraps() {
    let mut seen = vec![Layout::ALL[0]];
    let mut l = Layout::ALL[0].next();
    while l != Layout::ALL[0] {
        seen.push(l);
        l = l.next();
    }
    assert_eq!(seen, Layout::ALL);
}

#[test]
fn refresh_defaults_overrides_and_rules() {
    use std::time::Duration;
    let cfg = load(include_str!("../../../examples/config/full-stack.yaml")).unwrap();
    // The example overrides pve's `every`: 3x its own value, not the global 180.
    assert_eq!(
        cfg.refresh.for_source("pve"),
        (Duration::from_secs(30), Duration::from_secs(90))
    );
    assert_eq!(
        cfg.refresh.for_source("kuma"),
        (Duration::from_secs(60), Duration::from_secs(180))
    );
    let base = "unlock: none\nsources:\n  prom: { type: prometheus, url: https://p.example.lan }\nscreens: [home]\n";
    let cfg = load(&format!(
        "{base}refresh: {{ every: 30, stale_after: 120, sources: {{ prom: {{ every: 15 }} }} }}\n"
    ))
    .unwrap();
    // An override of `every` alone gets 3x its own value, not the global stale_after.
    assert_eq!(
        cfg.refresh.for_source("prom"),
        (Duration::from_secs(15), Duration::from_secs(45))
    );
    assert_eq!(
        cfg.refresh.for_source("other"),
        (Duration::from_secs(30), Duration::from_secs(120))
    );
    for (yaml, needle) in [
        ("refresh: { every: 5 }", "`every` must be 10-3600"),
        (
            "refresh: { every: 60, stale_after: 60 }",
            "`stale_after` must be more than",
        ),
        (
            "refresh: { sources: { nope: { every: 30 } } }",
            "`nope` is not a source",
        ),
        (
            "refresh: { sources: { prom: { every: 20, stale_after: 10 } } }",
            "refresh `prom`",
        ),
    ] {
        assert_invalid(&format!("{base}{yaml}\n"), needle);
    }
}

#[test]
fn idle_lock_after_default_never_and_limits() {
    use std::time::Duration;
    let base = "unlock: none\nsources:\n  prom: { type: prometheus, url: https://p.example.lan }\nscreens: [home]\n";
    let cfg = load(base).unwrap();
    assert_eq!(cfg.idle.lock_after(), Some(Duration::from_secs(600)));
    // A default `idle` is not written back.
    assert!(!cfg.to_yaml().unwrap().contains("idle"));
    let cfg = load(&format!("{base}idle: {{ lock_after: 0 }}\n")).unwrap();
    assert_eq!(cfg.idle.lock_after(), None);
    let cfg = load(&format!("{base}idle: {{ lock_after: 60 }}\n")).unwrap();
    assert_eq!(cfg.idle.lock_after(), Some(Duration::from_secs(60)));
    for v in ["30", "86401"] {
        assert_invalid(
            &format!("{base}idle: {{ lock_after: {v} }}\n"),
            "idle.lock_after",
        );
    }
    assert!(load(&format!("{base}idle: {{ nope: 1 }}\n")).is_err());
}

// ---------------------------------------------------------------------------
// Writing (the setup wizard saves what it builds)
// ---------------------------------------------------------------------------

#[test]
fn config_round_trips_through_yaml() {
    for yaml in [
        include_str!("../../../examples/config/full-stack.yaml"),
        include_str!("../../../examples/config/minimal-proxmox.yaml"),
    ] {
        let cfg = load(yaml).unwrap();
        let written = cfg.to_yaml().unwrap();
        assert_eq!(load(&written).unwrap(), cfg, "written:\n{written}");
    }
}

#[test]
fn defaults_are_not_written() {
    let cfg = load(
        "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://pve.example.lan:8006\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\nscreens: [home, proxmox]\n",
    )
    .unwrap();
    let written = cfg.to_yaml().unwrap();
    for key in [
        "refresh:",
        "console:",
        "portcheck:",
        "tls:",
        "home:",
        "k8s:",
    ] {
        assert!(!written.contains(key), "{key} written:\n{written}");
    }
}

#[test]
fn kuma_screen_needs_an_uptime_kuma_source() {
    let with = "unlock: pin\nsources:\n  kuma: { type: uptime_kuma, url: https://kuma.example.lan, api_key: { secret: kuma } }\nscreens: [home, kuma]\n";
    let cfg = Config::from_yaml(with).unwrap();
    assert!(cfg.screens.contains(&pocketops_core::config::Screen::Kuma));
    assert_eq!(pocketops_core::config::Screen::Kuma.name(), "kuma");
    // Without a Kuma source the screen is ignored, not an error.
    let without = "unlock: none\nsources: {}\nscreens: [home, kuma]\n";
    assert!(Config::from_yaml(without).is_ok());
}

#[test]
fn old_push_types_get_a_clear_error() {
    for ty in ["gotify", "ntfy"] {
        let yaml = format!(
            "unlock: pin\nsources:\n  pve: {{ type: proxmox, url: https://pve.example.org:8006, token_id: a@pve!b, token_secret: {{ secret: pve }} }}\n  push: {{ type: {ty}, url: https://push.example.org }}\n  kuma: {{ type: uptime_kuma, url: https://status.example.org, api_key: {{ secret: kuma }} }}\nscreens: [home]\n"
        );
        let err = load(&yaml).unwrap_err();
        let want = format!(
            "source type `{ty}` is not part of pocketops: push alerts belong to the separate pocketops-pager app"
        );
        assert!(
            matches!(&err, ConfigError::Parse(m) if m == &want),
            "got {err}"
        );
    }
}

#[test]
fn other_unknown_types_keep_the_normal_message() {
    let err = load("unlock: none\nsources:\n  x: { type: grafna, url: https://g.example.org }\nscreens: [home]\n")
        .unwrap_err();
    assert!(
        matches!(&err, ConfigError::Parse(m) if m.contains("expected one of") && !m.contains("pocketops-pager")),
        "got {err}"
    );
}
