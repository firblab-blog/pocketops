//! Every screen must stay inside the 320x170 display for any data a server
//! can send (within what the adapters accept): long names, odd numbers,
//! many rows, any selection. A draw outside the screen means text or bars
//! were not fitted and would be cut off or wrap on the device.

use std::convert::Infallible;

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use pocketops_core::adapters::alertmanager::{Alert, Alerts, Severity};
use pocketops_core::adapters::proxmox::{
    Guest, GuestKind, GuestState, Node, NodeState, ProxmoxStatus, Storage, Usage,
};
use pocketops_core::console::keys::Waiting;
use pocketops_core::console::term::Term;
use pocketops_core::model::{AreaStatus, Health};
use pocketops_core::portcheck::verdict::{Line, Mark, Report, Topic};
use pocketops_core::setup::wizard::{Ask, Question};
use pocketops_fb::screens;
use pocketops_fb::screens::alerts::{Data as AlData, View as AlView};
use pocketops_fb::screens::console::{Data as ConData, Fit, View as ConView};
use pocketops_fb::screens::k8s::{Data as K8sData, View as K8sView};
use pocketops_fb::screens::portcheck::{Data as PcData, View as PcView};
use pocketops_fb::screens::proxmox::{Data, Nav, View, draw};
use pocketops_fb::{HEIGHT, WIDTH};
use proptest::prelude::*;

/// A draw target that records whether anything was drawn off-screen.
struct Bounded {
    outside: usize,
}

impl OriginDimensions for Bounded {
    fn size(&self) -> Size {
        Size::new(WIDTH, HEIGHT)
    }
}

impl DrawTarget for Bounded {
    type Color = Rgb565;
    type Error = Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        let area = self.bounding_box();
        self.outside += pixels
            .into_iter()
            .filter(|Pixel(p, _)| !area.contains(*p))
            .count();
        Ok(())
    }
}

/// Names as the adapter delivers them: no control characters, at most 64.
fn name() -> impl Strategy<Value = String> {
    "[^\\p{Cc}]{1,64}"
}

fn usage() -> impl Strategy<Value = Option<Usage>> {
    prop::option::of((0.0f64..=1.0, 1.0f64..1e15).prop_map(|(f, total)| Usage {
        used: f * total,
        total,
    }))
}

fn status() -> impl Strategy<Value = ProxmoxStatus> {
    let state = prop_oneof![
        Just(NodeState::Online),
        Just(NodeState::Offline),
        Just(NodeState::Unknown)
    ];
    let node = (
        name(),
        state,
        prop::option::of(0.0f64..=1.0),
        usage(),
        usage(),
    )
        .prop_map(|(name, state, cpu, mem, disk)| Node {
            name,
            state,
            cpu,
            mem,
            disk,
            uptime: None,
        });
    let gstate = prop_oneof![
        Just(GuestState::Running),
        Just(GuestState::Stopped),
        Just(GuestState::Paused),
        Just(GuestState::Other)
    ];
    let guest = (
        any::<u64>(),
        name(),
        gstate,
        prop::option::of(0.0f64..=1.0),
        usage(),
    )
        .prop_map(|(vmid, name, state, cpu, mem)| (vmid, name, state, cpu, mem));
    (
        prop::collection::vec(node, 0..15),
        prop::collection::vec(guest, 0..30),
        prop::collection::vec((name(), usage(), any::<bool>()), 0..8),
    )
        .prop_map(|(mut nodes, guests, storage)| {
            nodes.sort_by(|a, b| a.name.cmp(&b.name));
            let first = nodes.first().map_or_else(String::new, |n| n.name.clone());
            ProxmoxStatus {
                guests: guests
                    .into_iter()
                    .map(|(vmid, name, state, cpu, mem)| Guest {
                        vmid,
                        name,
                        node: first.clone(),
                        kind: GuestKind::Vm,
                        state,
                        cpu,
                        mem,
                    })
                    .collect(),
                storage: storage
                    .into_iter()
                    .map(|(name, usage, available)| Storage {
                        name,
                        node: first.clone(),
                        usage,
                        available,
                    })
                    .collect(),
                nodes,
            }
        })
}

fn nav() -> impl Strategy<Value = Nav> {
    prop_oneof![
        Just(Nav::Up),
        Just(Nav::Down),
        Just(Nav::Enter),
        Just(Nav::Back)
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn proxmox_screen_never_draws_off_screen(
        s in status(),
        navs in prop::collection::vec(nav(), 0..30),
        clock in "[0-9:]{0,8}",
    ) {
        let view = navs.iter().fold(View::default(), |v, n| v.on(*n, &s));
        let mut target = Bounded { outside: 0 };
        draw(&mut target, &clock, Data::Ready(&s), &view, None).unwrap();
        prop_assert_eq!(target.outside, 0, "view {:?}", view);
    }
}

fn alerts() -> impl Strategy<Value = Alerts> {
    let severity = prop_oneof![
        Just(Severity::Critical),
        Just(Severity::Warning),
        Just(Severity::Info)
    ];
    // Summaries as the adapter delivers them: no control characters, at
    // most 200.
    let alert = (
        name(),
        severity,
        prop::option::of("[^\\p{Cc}]{1,200}"),
        prop::option::of(any::<i64>()),
    )
        .prop_map(|(name, severity, summary, starts_at)| Alert {
            name,
            severity,
            summary,
            starts_at,
        });
    prop::collection::vec(alert, 0..25).prop_map(|alerts| Alerts { alerts })
}

fn health() -> impl Strategy<Value = Health> {
    prop_oneof![
        Just(Health::Ok),
        Just(Health::Warn),
        Just(Health::Unknown),
        Just(Health::Crit)
    ]
}

fn k8s_rows() -> impl Strategy<Value = Vec<AreaStatus>> {
    let row = (name(), health(), "[^\\p{Cc}]{0,30}", "[^\\p{Cc}]{0,60}")
        .prop_map(|(label, h, metric, summary)| AreaStatus::new(label, h, metric, summary));
    prop::collection::vec(row, 0..20)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn alerts_screen_never_draws_off_screen(
        a in alerts(),
        navs in prop::collection::vec(nav(), 0..30),
        now in any::<i64>(),
        clock in "[0-9:]{0,8}",
    ) {
        let view = navs.iter().fold(AlView::default(), |v, n| v.on(*n, &a));
        let mut target = Bounded { outside: 0 };
        screens::alerts::draw(&mut target, &clock, now, AlData::Ready(&a), &view, None).unwrap();
        prop_assert_eq!(target.outside, 0, "view {:?}", view);
    }

    #[test]
    fn k8s_screen_never_draws_off_screen(
        rows in k8s_rows(),
        navs in prop::collection::vec(nav(), 0..30),
        clock in "[0-9:]{0,8}",
    ) {
        let view = navs.iter().fold(K8sView::default(), |v, n| v.on(*n, rows.len()));
        let mut target = Bounded { outside: 0 };
        screens::k8s::draw(&mut target, &clock, K8sData::Ready(&rows), view, None).unwrap();
        prop_assert_eq!(target.outside, 0, "view {:?}", view);
    }
}

fn report() -> impl Strategy<Value = Report> {
    let mark = prop_oneof![
        Just(Mark::Pass),
        Just(Mark::Warn),
        Just(Mark::Fail),
        Just(Mark::Unknown),
        Just(Mark::Info)
    ];
    let topic = prop_oneof![
        Just(Topic::Map),
        Just(Topic::Link),
        Just(Topic::Switch),
        Just(Topic::Vlan),
        Just(Topic::Gateway),
        Just(Topic::Tagged),
        name().prop_map(Topic::Reach)
    ];
    let line = (topic, mark, "[^\\p{Cc}]{0,200}").prop_map(|(topic, mark, text)| Line {
        topic,
        mark,
        text,
    });
    (
        any::<bool>(),
        prop::option::of("[^\\p{Cc}]{1,140}"),
        prop::collection::vec(line, 0..40),
    )
        .prop_map(|(with_map, port_label, lines)| Report {
            with_map,
            port_label,
            lines,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn portcheck_screen_never_draws_off_screen(
        r in report(),
        navs in prop::collection::vec(nav(), 0..30),
        checking in any::<bool>(),
        clock in "[0-9:]{0,8}",
    ) {
        let view = navs.iter().fold(PcView::default(), |v, n| v.on(*n, &r));
        let data = if checking { PcData::Checking(Some(&r)) } else { PcData::Ready(&r) };
        let mut target = Bounded { outside: 0 };
        screens::portcheck::draw(&mut target, &clock, data, &view, None).unwrap();
        prop_assert_eq!(target.outside, 0, "view {:?}", view);
    }
}

fn waiting() -> impl Strategy<Value = Waiting> {
    prop_oneof![
        Just(Waiting::Nothing),
        Just(Waiting::Command),
        Just(Waiting::BreakConfirm)
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn console_screen_never_draws_off_screen(
        output in prop::collection::vec(any::<u8>(), 0..4096),
        full in any::<bool>(),
        back in 0usize..600,
        w in waiting(),
        tx in any::<bool>(),
        device in "[^\\p{Cc}]{1,120}",
        clock in "[0-9:]{0,8}",
    ) {
        let mut term = Term::new();
        term.feed(&output);
        let fit = if full { Fit::Full } else { Fit::Zoom };
        let view = ConView { fit, back };
        let data = ConData::Open { term: &term, device: &device, baud: 9600, waiting: w, tx };
        let mut target = Bounded { outside: 0 };
        screens::console::draw(&mut target, &clock, data, view).unwrap();
        prop_assert_eq!(target.outside, 0);
        let closed = ConData::Closed { device: &device, reason: &device };
        let mut target = Bounded { outside: 0 };
        screens::console::draw(&mut target, &clock, closed, view).unwrap();
        prop_assert_eq!(target.outside, 0);
    }
}

fn text() -> impl Strategy<Value = String> {
    "[^\\p{Cc}]{0,200}"
}

fn ask() -> impl Strategy<Value = Ask> {
    let opts = || prop::collection::vec(text(), 0..20);
    prop_oneof![
        (opts(), any::<usize>()).prop_map(|(options, default)| Ask::Choose { options, default }),
        (opts(), prop::collection::vec(any::<bool>(), 0..20))
            .prop_map(|(options, selected)| Ask::MultiChoose { options, selected }),
        prop::option::of(text()).prop_map(|default| Ask::Text { default }),
        Just(Ask::Secret),
        Just(Ask::NewPassphrase),
        Just(Ask::Passphrase),
        any::<bool>().prop_map(|default| Ask::Confirm { default }),
        (text(), text()).prop_map(|(fingerprint, where_to_look)| Ask::Fingerprint {
            fingerprint,
            where_to_look
        }),
        text().prop_map(|source| Ask::Testing { source }),
        opts().prop_map(|lines| Ask::Review { lines }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn setup_screen_never_draws_off_screen(
        title in text(),
        body in prop::collection::vec(text(), 0..6),
        kind in ask(),
        error in prop::option::of(text()),
        warning in prop::option::of(text()),
        typed in "[^\\p{Cc}]{0,300}",
        masked in any::<bool>(),
        reveal in any::<bool>(),
        cursor in 0usize..40,
    ) {
        use pocketops_core::console::keys::Key;
        use pocketops_fb::screens::setup::Editor;
        let q = Question { title, body, kind, error, warning };
        let mut editor = Editor::new(masked);
        for c in typed.chars() {
            editor.on(Key::Char(c));
        }
        if reveal {
            editor.on(Key::Tab);
        }
        let mut target = Bounded { outside: 0 };
        screens::setup::draw(&mut target, &q, &editor, cursor).unwrap();
        prop_assert_eq!(target.outside, 0);
    }
}

fn kuma_status() -> impl Strategy<Value = pocketops_core::adapters::uptime_kuma::KumaStatus> {
    use pocketops_core::adapters::uptime_kuma::{KumaStatus, Monitor, MonitorState};
    let state = prop_oneof![
        Just(MonitorState::Up),
        Just(MonitorState::Down),
        Just(MonitorState::Pending),
        Just(MonitorState::Maintenance),
        Just(MonitorState::Unknown)
    ];
    // Names, types and targets as the adapter delivers them: no control
    // characters, capped (64, 16, 120); names up to 200 here to be safe.
    let monitor = (
        any::<u64>(),
        "[^\\p{Cc}]{1,200}",
        state,
        prop::option::of(0.0f64..1e7),
        prop::option::of(-36_500i32..36_500),
        prop::option::of(any::<bool>()),
        prop::option::of("[^\\p{Cc}]{1,16}"),
        prop::option::of("[^\\p{Cc}]{1,120}"),
    )
        .prop_map(
            |(id, name, state, response_ms, cert_days, cert_valid, kind, target)| Monitor {
                id,
                name,
                state,
                response_ms,
                cert_days,
                cert_valid,
                kind,
                target,
            },
        );
    prop::collection::vec(monitor, 0..40).prop_map(|monitors| KumaStatus { monitors })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn kuma_screen_never_draws_off_screen(
        s in kuma_status(),
        navs in prop::collection::vec(nav(), 0..30),
        clock in "[0-9:]{0,8}",
    ) {
        use pocketops_fb::screens::kuma;
        let view = navs.iter().fold(kuma::View::default(), |v, n| v.on(*n, &s));
        let mut target = Bounded { outside: 0 };
        kuma::draw(&mut target, &clock, kuma::Data::Ready(&s), view, None).unwrap();
        prop_assert_eq!(target.outside, 0, "view {:?}", view);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Any number of tiles, any counts and labels: nothing off-screen, and
    /// a count pill never leaves its tile (tiles are checked on page 1).
    #[test]
    fn launcher_never_draws_off_screen(
        n in 0usize..=20,
        selected in 0usize..25,
        counts in prop::collection::vec(prop::option::of(0u32..=100_000), 20),
        labels in prop::collection::vec("[^\\p{Cc}]{1,40}", 20),
        summary in "[^\\p{Cc}]{0,200}",
        clock in "[0-9:]{0,8}",
    ) {
        use pocketops_core::launcher::{Badge, Grid};
        use pocketops_core::model::Health;
        use pocketops_fb::assets::ICON_GEAR;
        use pocketops_fb::screens::launcher::{self, HomeTile};
        let tiles: Vec<HomeTile> = (0..n)
            .map(|i| HomeTile {
                icon: &ICON_GEAR,
                label: &labels[i],
                badge: counts[i].map(|c| Badge { health: Health::Crit, count: Some(c) }),
            })
            .collect();
        let mut target = Bounded { outside: 0 };
        let grid = Grid::new(n, selected);
        launcher::draw(&mut target, &tiles, grid, (Health::Warn, &summary), Some("12m"), &clock).unwrap();
        prop_assert_eq!(target.outside, 0);
        prop_assert!(launcher::pill_width(counts.iter().flatten().copied().max().unwrap_or(0)) <= 90);
    }
}
