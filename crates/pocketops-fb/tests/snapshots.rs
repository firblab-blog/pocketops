//! Snapshot tests: render every screen in every state at 1:1 and compare
//! pixel-for-pixel with the reviewed PNGs in `tests/snapshots/`.
//!
//! After an intentional visual change, regenerate and review the PNGs:
//!
//! ```bash
//! UPDATE_SNAPSHOTS=1 cargo test -p pocketops-fb --test snapshots
//! git status crates/pocketops-fb/tests/snapshots/
//! ```

use std::path::PathBuf;

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics_simulator::{OutputSettingsBuilder, SimulatorDisplay};
use std::time::Duration;

use pocketops_core::adapters::alertmanager::{self, Alerts, AmError};
use pocketops_core::adapters::prometheus::PromError;
use pocketops_core::adapters::proxmox::{self, ProxmoxError};
use pocketops_core::console::Outcome;
use pocketops_core::console::keys::Waiting;
use pocketops_core::net::NetError;
use pocketops_core::portcheck::verdict::Report;
use pocketops_core::unlock::{Message, View};
use pocketops_fb::screens::Nav;
use pocketops_fb::screens::alerts::{Data as AlData, View as AlView};
use pocketops_fb::screens::console::{Data as ConData, View as ConView};
use pocketops_fb::screens::k8s::{Data as K8sData, View as K8sView};
use pocketops_fb::screens::portcheck::{Data as PcData, View as PcView};
use pocketops_fb::screens::proxmox::{Data, Page, View as PxView};
use pocketops_fb::{HEIGHT, WIDTH, sample, screens};

fn check(name: &str, actual: &SimulatorDisplay<Rgb565>) -> Result<(), String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(format!("{name}.png"));

    if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{name}: {e}"))?;
        }
        let settings = OutputSettingsBuilder::new().scale(1).build();
        actual
            .to_rgb_output_image(&settings)
            .save_png(&path)
            .map_err(|e| format!("{name}: cannot write {}: {e}", path.display()))?;
        return Ok(());
    }

    let expected = SimulatorDisplay::<Rgb565>::load_png(&path)
        .map_err(|e| format!("{name}: missing snapshot {} ({e})", path.display()))?;
    if *actual == expected {
        Ok(())
    } else {
        Err(format!("{name}: differs from {}", path.display()))
    }
}

fn unlock_states() -> Vec<(&'static str, View)> {
    let view = |typed, message, wait| View {
        typed,
        message,
        wait,
    };
    vec![
        ("prompt", view(0, Message::Prompt, None)),
        ("typing", view(4, Message::Prompt, None)),
        ("long-passphrase", view(40, Message::Prompt, None)),
        ("wrong", view(0, Message::Wrong { failures: 1 }, None)),
        (
            "backoff",
            view(0, Message::Wrong { failures: 3 }, Some(Duration::from_secs(5))),
        ),
        (
            "error",
            view(
                0,
                Message::Error(
                    "secret store needs 4194304 KiB / 3 passes to unlock, above the device limit; recreate it with `pocketops-secrets`".into(),
                ),
                None,
            ),
        ),
    ]
}

#[test]
fn unlock_screen_in_every_state_matches_its_snapshot() {
    let failures: Vec<String> = unlock_states()
        .into_iter()
        .filter_map(|(state, view)| {
            let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
            screens::unlock::draw(&mut display, &view, "14:02").unwrap();
            check(&format!("unlock-{state}"), &display).err()
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn proxmox_states() -> Vec<(
    &'static str,
    Option<pocketops_core::adapters::proxmox::ProxmoxStatus>,
    PxView,
)> {
    let problems = sample::proxmox();
    let at = |s: &proxmox::ProxmoxStatus, navs: &[Nav]| {
        navs.iter().fold(PxView::default(), |v, n| v.on(*n, s))
    };
    let many = sample::proxmox_many(12, 20);
    vec![
        ("nodes-problems", Some(problems.clone()), PxView::default()),
        (
            "nodes-selected",
            Some(problems.clone()),
            at(&problems, &[Nav::Down, Nav::Down]),
        ),
        (
            "nodes-healthy",
            Some(sample::proxmox_healthy()),
            PxView::default(),
        ),
        ("nodes-overflow-top", Some(many.clone()), PxView::default()),
        (
            "nodes-overflow-bottom",
            Some(many.clone()),
            at(&many, &[Nav::Down; 8]),
        ),
        (
            "nodes-empty",
            Some(proxmox::ProxmoxStatus::default()),
            PxView::default(),
        ),
        (
            "guests",
            Some(problems.clone()),
            at(&problems, &[Nav::Enter]),
        ),
        (
            "guests-stopped",
            Some(problems.clone()),
            at(&problems, &[Nav::Down, Nav::Down, Nav::Enter, Nav::Down]),
        ),
        (
            "guests-none",
            Some(problems.clone()),
            at(&problems, &[Nav::Down, Nav::Enter]),
        ),
        (
            "guests-scrolled",
            Some(many.clone()),
            at(
                &many,
                &[
                    Nav::Enter,
                    Nav::Down,
                    Nav::Down,
                    Nav::Down,
                    Nav::Down,
                    Nav::Down,
                    Nav::Down,
                    Nav::Down,
                    Nav::Down,
                ],
            ),
        ),
        (
            "guests-node-gone",
            Some(problems.clone()),
            PxView {
                page: Page::Guests("pve-09".into()),
                node: 0,
                guest: 0,
            },
        ),
        ("waiting", None, PxView::default()),
    ]
}

#[test]
fn proxmox_screen_in_every_state_matches_its_snapshot() {
    let mut failures: Vec<String> = proxmox_states()
        .into_iter()
        .filter_map(|(state, status, view)| {
            let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
            let data = status.as_ref().map_or(Data::Waiting, Data::Ready);
            screens::proxmox::draw(&mut display, "14:02", data, &view, None).unwrap();
            check(&format!("proxmox-{state}"), &display).err()
        })
        .collect();

    let auth = proxmox::area_from_error(&ProxmoxError::Net(NetError::Status {
        host: "pve.example.lan".into(),
        status: 401,
    }));
    let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
    screens::proxmox::draw(
        &mut display,
        "14:02",
        Data::Failed(&auth),
        &PxView::default(),
        None,
    )
    .unwrap();
    failures.extend(check("proxmox-failed", &display).err());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn alerts_states() -> Vec<(&'static str, Option<Alerts>, AlView)> {
    let problems = sample::alerts();
    let at = |s: &Alerts, navs: &[Nav]| navs.iter().fold(AlView::default(), |v, n| v.on(*n, s));
    let many = sample::alerts_many(15);
    vec![
        ("list", Some(problems.clone()), AlView::default()),
        (
            "list-selected",
            Some(problems.clone()),
            at(&problems, &[Nav::Down, Nav::Down, Nav::Down]),
        ),
        (
            "list-quiet",
            Some(sample::alerts_quiet()),
            AlView::default(),
        ),
        ("list-empty", Some(Alerts::default()), AlView::default()),
        ("list-overflow-top", Some(many.clone()), AlView::default()),
        (
            "list-overflow-bottom",
            Some(many.clone()),
            at(&many, &[Nav::Down; 15]),
        ),
        (
            "detail",
            Some(problems.clone()),
            at(&problems, &[Nav::Enter]),
        ),
        (
            "detail-long-name",
            Some(problems.clone()),
            at(
                &problems,
                &[Nav::Down, Nav::Down, Nav::Down, Nav::Down, Nav::Enter],
            ),
        ),
        (
            "detail-no-start",
            Some(problems.clone()),
            at(&problems, &[Nav::Down; 5]).on(Nav::Enter, &problems),
        ),
        (
            "detail-resolved",
            Some(sample::alerts_quiet()),
            at(&problems, &[Nav::Enter]),
        ),
        ("waiting", None, AlView::default()),
    ]
}

#[test]
fn alerts_screen_in_every_state_matches_its_snapshot() {
    let mut failures: Vec<String> = alerts_states()
        .into_iter()
        .filter_map(|(state, alerts, view)| {
            let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
            let data = alerts.as_ref().map_or(AlData::Waiting, AlData::Ready);
            screens::alerts::draw(&mut display, "14:02", sample::ALERTS_NOW, data, &view, None)
                .unwrap();
            check(&format!("alerts-{state}"), &display).err()
        })
        .collect();

    let auth = alertmanager::area_from_error(&AmError::Prom(PromError::Net(NetError::Status {
        host: "grafana.example.lan".into(),
        status: 403,
    })));
    let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
    screens::alerts::draw(
        &mut display,
        "14:02",
        sample::ALERTS_NOW,
        AlData::Failed(&auth),
        &AlView::default(),
        None,
    )
    .unwrap();
    failures.extend(check("alerts-failed", &display).err());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn k8s_screen_in_every_state_matches_its_snapshot() {
    let many = sample::k8s_many(12);
    let states: Vec<(&str, Option<Vec<_>>, K8sView)> = vec![
        ("problems", Some(sample::k8s()), K8sView::default()),
        ("healthy", Some(sample::k8s_healthy()), K8sView::default()),
        ("empty", Some(Vec::new()), K8sView::default()),
        ("overflow-top", Some(many.clone()), K8sView::default()),
        (
            "overflow-bottom",
            Some(many.clone()),
            (0..many.len()).fold(K8sView::default(), |v, _| v.on(Nav::Down, many.len())),
        ),
        ("waiting", None, K8sView::default()),
    ];
    let failures: Vec<String> = states
        .into_iter()
        .filter_map(|(state, rows, view)| {
            let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
            let data = rows.as_deref().map_or(K8sData::Waiting, K8sData::Ready);
            screens::k8s::draw(&mut display, "14:02", data, view, None).unwrap();
            check(&format!("k8s-{state}"), &display).err()
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn portcheck_screen_in_every_state_matches_its_snapshot() {
    let problems = sample::portcheck();
    let at = |r: &Report, navs: &[Nav]| navs.iter().fold(PcView::default(), |v, n| v.on(*n, r));
    let ok = sample::portcheck_ok();
    let wrong = sample::portcheck_wrong_vlan();
    let none = sample::portcheck_no_map();
    let bad_map = sample::portcheck_map_problem();
    let states: Vec<(&str, PcData, PcView)> = vec![
        ("problems", PcData::Ready(&problems), PcView::default()),
        (
            "scrolled",
            PcData::Ready(&problems),
            at(&problems, &[Nav::Down; 8]),
        ),
        ("ok", PcData::Ready(&ok), PcView::default()),
        ("wrong-vlan", PcData::Ready(&wrong), PcView::default()),
        ("no-map", PcData::Ready(&none), PcView::default()),
        ("map-problem", PcData::Ready(&bad_map), PcView::default()),
        (
            "detail-reach",
            PcData::Ready(&problems),
            at(&problems, &[Nav::Down; 7]).on(Nav::Enter, &problems),
        ),
        (
            "detail-gone",
            PcData::Ready(&wrong),
            at(&problems, &[Nav::Down; 7]).on(Nav::Enter, &problems),
        ),
        (
            "checking",
            PcData::Checking(Some(&problems)),
            PcView::default(),
        ),
        ("checking-first", PcData::Checking(None), PcView::default()),
        ("idle", PcData::Idle, PcView::default()),
    ];
    let failures: Vec<String> = states
        .into_iter()
        .filter_map(|(state, data, view)| {
            let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
            screens::portcheck::draw(&mut display, "14:02", data, &view, None).unwrap();
            check(&format!("portcheck-{state}"), &display).err()
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn console_screen_in_every_state_matches_its_snapshot() {
    let t = sample::console_term();
    let long = sample::console_term_long();
    let open = |term, waiting, tx| ConData::Open {
        term,
        device: "/dev/ttyUSB0",
        baud: 115_200,
        waiting,
        tx,
    };
    let zoom = ConView::default();
    let full = zoom.on(Outcome::Zoom, 0);
    let back = zoom.on(Outcome::Page(true), long.scrollback_len());
    let states: Vec<(&str, ConData, ConView)> = vec![
        ("zoom", open(&t, Waiting::Nothing, false), zoom),
        ("full", open(&t, Waiting::Nothing, false), full),
        (
            "zoom-right-half",
            open(&long, Waiting::Nothing, false),
            zoom,
        ),
        ("tx", open(&t, Waiting::Nothing, true), zoom),
        ("prefix", open(&t, Waiting::Command, false), zoom),
        (
            "break-confirm",
            open(&t, Waiting::BreakConfirm, false),
            zoom,
        ),
        ("scrolled-back", open(&long, Waiting::Nothing, false), back),
        (
            "closed",
            ConData::Closed {
                device: "/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_A10ABCDE-if00-port0",
                reason: "no permission to open /dev/ttyUSB0 (add the user to the dialout group)",
            },
            zoom,
        ),
    ];
    let failures: Vec<String> = states
        .into_iter()
        .filter_map(|(state, data, view)| {
            let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
            screens::console::draw(&mut display, "14:02", data, view).unwrap();
            check(&format!("console-{state}"), &display).err()
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn setup_screens_match_their_snapshots() {
    let failures: Vec<String> = sample::setup()
        .into_iter()
        .filter_map(|(name, q, editor, cursor)| {
            let mut display = SimulatorDisplay::new(Size::new(WIDTH, HEIGHT));
            screens::setup::draw(&mut display, &q, &editor, cursor).unwrap();
            check(&format!("setup-{name}"), &display).err()
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The new foundation's type and icons (U1): the three faces, then each
/// icon in a health colour on a tile background.
#[test]
fn ui_text_matches_its_snapshot() {
    use embedded_graphics::pixelcolor::Rgb888;
    use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
    use pocketops_fb::assets::{
        BOLD_9, ICON_BELL, ICON_GEAR, ICON_PLUG, ICON_PULSE, ICON_SERVER, ICON_TERMINAL,
        ICON_WHEEL, REGULAR_9, SEMIBOLD_11,
    };
    use pocketops_fb::ui::text::{self, Align};
    let c = |r, g, b| Rgb565::from(Rgb888::new(r, g, b));
    let (bg, card, fg) = (c(11, 15, 20), c(21, 27, 35), c(230, 237, 243));
    let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
    d.clear(bg).unwrap();
    text::draw(
        &mut d,
        &SEMIBOLD_11,
        "pocketops 14:02 · Proxmox Kuma",
        6,
        14,
        Align::Left,
        fg,
        bg,
    )
    .unwrap();
    text::draw(
        &mut d,
        &REGULAR_9,
        "Regular 9: open move lock · 2m ago · °µ½ ÄÖÜ",
        6,
        28,
        Align::Left,
        fg,
        bg,
    )
    .unwrap();
    text::draw(
        &mut d,
        &BOLD_9,
        "Bold 9: 47/48 999+ ⏎ ←↑↓→",
        6,
        40,
        Align::Left,
        fg,
        bg,
    )
    .unwrap();
    text::draw(&mut d, &SEMIBOLD_11, "right", 314, 40, Align::Right, fg, bg).unwrap();
    let health = [
        c(63, 185, 80),
        c(210, 153, 34),
        c(248, 81, 73),
        c(110, 118, 129),
    ];
    let icons = [
        &ICON_SERVER,
        &ICON_PULSE,
        &ICON_BELL,
        &ICON_WHEEL,
        &ICON_PLUG,
        &ICON_TERMINAL,
        &ICON_GEAR,
    ];
    for (i, icon) in icons.iter().enumerate() {
        let x = 6 + i32::try_from(i).unwrap() * 44;
        Rectangle::new(Point::new(x, 52), Size::new(40, 40))
            .into_styled(PrimitiveStyle::with_fill(card))
            .draw(&mut d)
            .unwrap();
        text::icon(&mut d, icon, x + 7, 59, health[i % 4], card).unwrap();
    }
    let lines = text::wrap(
        &REGULAR_9,
        "start over (deletes the stored tokens) and enter them again later",
        150,
        2,
    );
    for (i, l) in lines.iter().enumerate() {
        let y = 110 + i32::try_from(i).unwrap() * 12;
        text::draw(&mut d, &REGULAR_9, l, 6, y, Align::Left, fg, bg).unwrap();
    }
    let fitted = text::fit(&SEMIBOLD_11, "a label far too long for its tile", 100);
    text::draw(&mut d, &SEMIBOLD_11, &fitted, 6, 150, Align::Left, fg, bg).unwrap();
    check("ui-text", &d).unwrap();
}

/// The shared frame (U1): plain, and with page dots and a stale age.
#[test]
fn ui_frame_matches_its_snapshots() {
    use pocketops_fb::theme;
    use pocketops_fb::ui::frame::{self, TopBar};
    let cases = [
        (
            "ui-frame-plain",
            TopBar {
                title: "pocketops",
                page: None,
                age: None,
                clock: "14:02",
            },
        ),
        (
            "ui-frame-paged-stale",
            TopBar {
                title: "pocketops",
                page: Some((1, 2)),
                age: Some("3m"),
                clock: "23:59",
            },
        ),
    ];
    for (name, bar) in cases {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        d.clear(theme::ui::BG).unwrap();
        frame::top_bar(&mut d, &bar).unwrap();
        frame::footer(&mut d, &[("⏎", "open"), ("←↑↓→", "move"), ("L", "lock")]).unwrap();
        check(name, &d).unwrap();
    }
}

/// KUMA (U2): list, detail, failure and waiting states.
#[test]
fn kuma_screen_in_every_state_matches_its_snapshot() {
    use pocketops_fb::screens::kuma::{self, Data as KData, Page as KPage, View as KView};
    let s = sample::kuma();
    let up = sample::kuma_all_up();
    let many = sample::kuma_many(20);
    let failed = pocketops_core::model::AreaStatus::new(
        "KUMA",
        pocketops_core::model::Health::Unknown,
        "?",
        "auth failed (401)",
    );
    let list = |selected| KView {
        page: KPage::List,
        selected,
    };
    let detail = |id| KView {
        page: KPage::Detail(id),
        selected: 0,
    };
    let cases: Vec<(&str, KData, KView)> = vec![
        ("kuma-list-problems", KData::Ready(&s), list(0)),
        ("kuma-list-all-up", KData::Ready(&up), list(1)),
        ("kuma-list-maintenance", KData::Ready(&s), list(5)),
        ("kuma-list-overflow-top", KData::Ready(&many), list(0)),
        ("kuma-list-overflow-bottom", KData::Ready(&many), list(19)),
        ("kuma-detail", KData::Ready(&s), detail(3)),
        ("kuma-detail-no-cert", KData::Ready(&s), detail(2)),
        ("kuma-detail-gone", KData::Ready(&s), detail(99)),
        ("kuma-failed", KData::Failed(&failed), list(0)),
        ("kuma-waiting", KData::Waiting, list(0)),
    ];
    let mut failures = Vec::new();
    for (name, data, view) in cases {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        kuma::draw(&mut d, "14:02", data, view, None).unwrap();
        if let Err(e) = check(name, &d) {
            failures.push(e);
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A launcher snapshot case: name, tiles, selected, summary, stale age.
type LauncherCase<'a> = (
    &'a str,
    &'a [pocketops_fb::screens::launcher::HomeTile<'a>],
    usize,
    (pocketops_core::model::Health, &'a str),
    Option<&'a str>,
);

/// HOME as a launcher (U3): the approved spike's four states, then more.
#[test]
#[allow(clippy::too_many_lines)] // one case table
fn launcher_in_every_state_matches_its_snapshot() {
    use pocketops_core::config::Screen as S;
    use pocketops_core::launcher::{Badge, Grid, Tile};
    use pocketops_core::model::Health::{Crit, Ok as Good, Unknown, Warn};
    use pocketops_fb::screens::launcher::{self, HomeTile, icon_for};
    let tile = |t: Tile, badge: Option<Badge>| {
        let (icon, label) = icon_for(t);
        HomeTile { icon, label, badge }
    };
    let b = |health, count| Some(Badge { health, count });
    let problems = vec![
        tile(Tile::Screen(S::Proxmox), b(Good, None)),
        tile(Tile::Screen(S::Kuma), b(Crit, Some(1))),
        tile(Tile::Screen(S::Alerts), b(Warn, Some(2))),
        tile(Tile::Screen(S::K8s), b(Good, None)),
        tile(Tile::Screen(S::Portcheck), None),
        tile(Tile::Setup, None),
    ];
    let healthy = vec![
        tile(Tile::Screen(S::Proxmox), b(Good, None)),
        tile(Tile::Screen(S::Kuma), b(Good, None)),
        tile(Tile::Screen(S::Alerts), b(Good, None)),
        tile(Tile::Screen(S::K8s), b(Good, None)),
        tile(Tile::Screen(S::Portcheck), None),
        tile(Tile::Setup, None),
    ];
    let few = vec![
        tile(Tile::Screen(S::Proxmox), b(Good, None)),
        tile(Tile::Screen(S::Kuma), b(Unknown, None)),
        tile(Tile::Screen(S::Portcheck), None),
        tile(Tile::Setup, None),
    ];
    let mut paged = problems.clone();
    paged.insert(5, tile(Tile::Screen(S::Console), None));
    let none = vec![
        tile(Tile::Screen(S::Portcheck), None),
        tile(Tile::Setup, None),
    ];
    let mut long = problems.clone();
    long[0] = tile(Tile::Screen(S::Proxmox), b(Crit, Some(250_000)));
    long[3] = tile(Tile::Screen(S::K8s), b(Warn, Some(12)));
    let cases: Vec<LauncherCase> = vec![
        (
            "home-problems",
            &problems,
            0,
            (Crit, "2 need attention: Kuma, Alerts"),
            None,
        ),
        ("home-healthy", &healthy, 2, (Good, "All good"), None),
        (
            "home-few-unknown",
            &few,
            1,
            (Unknown, "1 unknown: Kuma"),
            None,
        ),
        (
            "home-paged",
            &paged,
            5,
            (Crit, "2 need attention: Kuma, Alerts"),
            None,
        ),
        (
            "home-paged-second",
            &paged,
            6,
            (Crit, "2 need attention: Kuma, Alerts"),
            None,
        ),
        ("home-no-sources", &none, 0, (Good, "All good"), None),
        (
            "home-stale-age",
            &healthy,
            0,
            (Good, "All good"),
            Some("4m"),
        ),
        (
            "home-long-summary",
            &long,
            0,
            (
                Crit,
                "4 need attention: Proxmox, Kuma, Alerts, K8s, and a long tail of words",
            ),
            None,
        ),
    ];
    let mut failures = Vec::new();
    for (name, tiles, selected, summary, age) in cases {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        let grid = Grid::new(tiles.len(), selected);
        launcher::draw(&mut d, tiles, grid, summary, age, "14:02").unwrap();
        if let Err(e) = check(name, &d) {
            failures.push(e);
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
