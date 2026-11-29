//! KUMA: Uptime Kuma's monitors, problems first, in the new visual style
//! (U2 of the HOME launcher plan). Enter opens a monitor's detail; Esc goes
//! back to the list.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use pocketops_core::adapters::uptime_kuma::{KumaStatus, Monitor, MonitorState};
use pocketops_core::model::{AreaStatus, Health};

pub use super::Nav;
use crate::assets::{REGULAR_9, SEMIBOLD_11};
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::list::{self, LEFT, RIGHT};
use crate::ui::text::{self, Align};
use crate::widgets::window;
use crate::{HEIGHT, WIDTH};

/// What there is to show.
#[derive(Debug, Clone, Copy)]
pub enum Data<'a> {
    /// No read has finished yet.
    Waiting,
    /// Current data.
    Ready(&'a KumaStatus),
    /// Why there is no current data (failed or stale).
    Failed(&'a AreaStatus),
}

/// Which page is showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Page {
    /// The monitor list.
    #[default]
    List,
    /// One monitor, by Kuma's id, so a refresh never switches it to another.
    Detail(u64),
}

/// What the screen shows: the page and the selected row (kept while a
/// detail is open, so Back returns to the same row).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct View {
    /// The page.
    pub page: Page,
    /// The selected row in [`ordered`] order.
    pub selected: usize,
}

impl View {
    /// Apply a key. Movement stops at the ends; a selection past the end
    /// (the list shrank) is clamped first.
    #[must_use]
    pub fn on(self, nav: Nav, s: &KumaStatus) -> Self {
        let last = s.monitors.len().saturating_sub(1);
        let v = Self {
            selected: self.selected.min(last),
            ..self
        };
        match (v.page, nav) {
            (Page::List, Nav::Up) => Self {
                selected: v.selected.saturating_sub(1),
                ..v
            },
            (Page::List, Nav::Down) => Self {
                selected: (v.selected + 1).min(last),
                ..v
            },
            (Page::List, Nav::Enter) => match ordered(s).get(v.selected) {
                Some(m) => Self {
                    page: Page::Detail(m.id),
                    ..v
                },
                None => v,
            },
            (Page::Detail(_), Nav::Back) => Self {
                page: Page::List,
                ..v
            },
            _ => v,
        }
    }
}

/// Sort rank: down, pending, unknown, certificate warnings, up,
/// maintenance.
fn rank(m: &Monitor) -> u8 {
    match m.state {
        MonitorState::Down => 0,
        MonitorState::Pending => 1,
        MonitorState::Unknown => 2,
        MonitorState::Up if m.cert_expiring() => 3,
        MonitorState::Up => 4,
        MonitorState::Maintenance => 5,
    }
}

/// The monitors in display order: problems first, then by name and id.
#[must_use]
pub fn ordered(s: &KumaStatus) -> Vec<&Monitor> {
    let mut v: Vec<&Monitor> = s.monitors.iter().collect();
    v.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.name.cmp(&b.name))
            .then(a.id.cmp(&b.id))
    });
    v
}

/// The most useful fact about a monitor, for the right of its row.
#[must_use]
pub fn fact(m: &Monitor) -> String {
    match m.state {
        MonitorState::Down => "down".into(),
        MonitorState::Pending => "pending".into(),
        MonitorState::Unknown => "unknown".into(),
        MonitorState::Maintenance => "maint".into(),
        MonitorState::Up => match (m.cert_expiring(), m.cert_days, m.response_ms) {
            (true, Some(d), _) => format!("cert {d}d"),
            (_, _, Some(ms)) => format!("{ms:.0} ms"),
            _ => String::new(),
        },
    }
}

/// List rows on screen (including "N more" lines and the banner).
/// Shown for a missing value (ASCII: every character drawn must be in the
/// generated faces, or it falls back to `?`).
const NONE: &str = "-";

/// A monitor's dot colour, and whether it is drawn outlined (maintenance:
/// planned, not a problem, never coloured).
fn dot_of(m: &Monitor) -> (Rgb565, bool) {
    match m.state {
        MonitorState::Maintenance => (ui_health(Health::Unknown), true),
        _ => (ui_health(m.health()), false),
    }
}

/// Draw the KUMA screen. `age` is shown in the top bar when the data is
/// stale.
///
/// # Errors
/// Propagates the draw target's error.
pub fn draw<D>(
    target: &mut D,
    clock: &str,
    data: Data,
    view: View,
    age: Option<&str>,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    Rectangle::new(Point::zero(), Size::new(WIDTH, HEIGHT))
        .into_styled(PrimitiveStyle::with_fill(ui::BG))
        .draw(target)?;
    frame::top_bar(
        target,
        &TopBar {
            title: "Kuma",
            page: None,
            age,
            clock,
        },
    )?;
    match data {
        Data::Waiting => {
            list::message(target, "Waiting for Uptime Kuma…")?;
            frame::footer(target, &[])
        }
        Data::Failed(a) => list::failed(
            target,
            "Can't read Uptime Kuma",
            &a.summary,
            a.health,
            &[("r", "retry")],
        ),
        Data::Ready(s) => match view.page {
            Page::List => monitors(target, s, view.selected),
            Page::Detail(id) => {
                if let Some(m) = s.monitors.iter().find(|m| m.id == id) {
                    detail(target, m)
                } else {
                    list::message(target, "No longer reported by Kuma")?;
                    frame::footer(target, &[("esc", "back")])
                }
            }
        },
    }
}

fn monitors<D>(target: &mut D, s: &KumaStatus, selected: usize) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let rows = ordered(s);
    if rows.is_empty() {
        list::message(target, "No active monitors")?;
        return frame::footer(target, &[("r", "refresh")]);
    }
    let all_up = rows.iter().all(|m| m.health() == Health::Ok);
    let mut slot = 0;
    if all_up {
        let label = format!("ALL UP · {} monitors", rows.len());
        list::banner(target, 0, &label, Health::Ok)?;
        slot = 1;
    }
    let win = window(rows.len(), list::SLOTS - slot, selected);
    let worst = |ms: &[&Monitor]| ms.iter().map(|m| m.health()).max();
    if win.above() > 0 {
        list::more(
            target,
            slot,
            win.above(),
            "above",
            worst(&rows[..win.start]),
        )?;
        slot += 1;
    }
    for (i, m) in rows.iter().enumerate().take(win.end).skip(win.start) {
        let top = list::row_top(slot);
        let bg = list::selection(target, slot, i == selected.min(rows.len() - 1))?;
        let (color, outlined) = dot_of(m);
        list::dot(target, list::dot_at(slot), color, outlined)?;
        let f = fact(m);
        let fw = text::draw(
            target,
            &SEMIBOLD_11,
            &f,
            RIGHT,
            top + list::BASELINE,
            Align::Right,
            ui::TEXT2,
            bg,
        )?;
        let room = list::TEXT_W.saturating_sub(fw + 8);
        let name = text::fit(&SEMIBOLD_11, &m.name, room);
        text::draw(
            target,
            &SEMIBOLD_11,
            &name,
            LEFT,
            top + list::BASELINE,
            Align::Left,
            ui::TEXT,
            bg,
        )?;
        slot += 1;
    }
    if win.below() > 0 {
        list::more(target, slot, win.below(), "below", worst(&rows[win.end..]))?;
    }
    frame::footer(target, &[("⏎", "open"), ("↑↓", "move"), ("r", "refresh")])
}

fn detail<D>(target: &mut D, m: &Monitor) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let (color, outlined) = dot_of(m);
    list::dot(target, Point::new(11, 30), color, outlined)?;
    let mut y = 34;
    for line in text::wrap(&SEMIBOLD_11, &m.name, 294, 2) {
        text::draw(
            target,
            &SEMIBOLD_11,
            &line,
            LEFT,
            y,
            Align::Left,
            ui::TEXT,
            ui::BG,
        )?;
        y += 14;
    }
    y += 6;
    let status = match m.state {
        MonitorState::Up => "up",
        MonitorState::Down => "down",
        MonitorState::Pending => "pending",
        MonitorState::Maintenance => "maintenance",
        MonitorState::Unknown => "unknown",
    };
    let mut facts: Vec<(&str, String)> = vec![("Status", status.into())];
    facts.push((
        "Response",
        m.response_ms
            .map_or_else(|| NONE.into(), |ms| format!("{ms:.0} ms")),
    ));
    if let Some(d) = m.cert_days {
        let note = match m.cert_valid {
            Some(false) => " (not valid)",
            _ if m.cert_expiring() => " (expires soon)",
            _ => "",
        };
        facts.push(("Certificate", format!("{d} days{note}")));
    }
    if let Some(k) = &m.kind {
        facts.push(("Type", k.clone()));
    }
    for (label, value) in &facts {
        text::draw(
            target,
            &SEMIBOLD_11,
            label,
            LEFT,
            y,
            Align::Left,
            ui::TEXT2,
            ui::BG,
        )?;
        let shown = text::fit(&SEMIBOLD_11, value, 200);
        text::draw(
            target,
            &SEMIBOLD_11,
            &shown,
            114,
            y,
            Align::Left,
            ui::TEXT,
            ui::BG,
        )?;
        y += 15;
    }
    if let Some(t) = &m.target {
        text::draw(
            target,
            &SEMIBOLD_11,
            "Target",
            LEFT,
            y,
            Align::Left,
            ui::TEXT2,
            ui::BG,
        )?;
        let room = frame::CONTENT_BOTTOM - y + 11;
        let lines = usize::try_from((room / 13).max(1)).unwrap_or(1);
        for line in text::wrap(&REGULAR_9, t, 200, lines) {
            text::draw(
                target,
                &REGULAR_9,
                &line,
                114,
                y,
                Align::Left,
                ui::TEXT,
                ui::BG,
            )?;
            y += 12;
        }
    }
    frame::footer(target, &[("esc", "back")])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;
    use pocketops_core::adapters::uptime_kuma::{KumaStatus, MonitorState};

    fn names(s: &KumaStatus) -> Vec<&str> {
        ordered(s).iter().map(|m| m.name.as_str()).collect()
    }

    #[test]
    fn problems_come_first_then_up_then_maintenance() {
        assert_eq!(
            names(&sample::kuma()),
            [
                "backup-nas",
                "Home Assistant",
                "Grafana",
                "Gitea",
                "Vault",
                "Old NAS"
            ]
        );
    }

    #[test]
    fn unknown_sorts_after_pending() {
        let mut s = sample::kuma();
        s.monitors[0].state = MonitorState::Unknown; // Gitea
        assert_eq!(&names(&s)[..3], ["backup-nas", "Home Assistant", "Gitea"]);
    }

    #[test]
    fn the_fact_is_the_most_useful_thing() {
        let s = sample::kuma();
        let fact_of = |name: &str| fact(s.monitors.iter().find(|m| m.name == name).unwrap());
        assert_eq!(fact_of("backup-nas"), "down");
        assert_eq!(fact_of("Home Assistant"), "pending");
        assert_eq!(fact_of("Grafana"), "cert 9d");
        assert_eq!(fact_of("Gitea"), "42 ms");
        assert_eq!(fact_of("Old NAS"), "maint");
    }

    #[test]
    fn enter_opens_by_id_and_back_keeps_the_row() {
        let s = sample::kuma();
        let v = View::default().on(Nav::Down, &s).on(Nav::Down, &s);
        assert_eq!(v.selected, 2);
        let d = v.on(Nav::Enter, &s);
        assert_eq!(d.page, Page::Detail(3), "Grafana is third in order, id 3");
        let back = d.on(Nav::Back, &s);
        assert_eq!((back.page, back.selected), (Page::List, 2));
        // Movement stops at the ends.
        assert_eq!(View::default().on(Nav::Up, &s).selected, 0);
        let last = (0..20).fold(View::default(), |v, _| v.on(Nav::Down, &s));
        assert_eq!(last.selected, s.monitors.len() - 1);
    }

    #[test]
    fn every_literal_drawn_is_in_the_faces() {
        use crate::assets::{REGULAR_9, SEMIBOLD_11};
        let literals = [
            NONE,
            "Kuma",
            "Waiting for Uptime Kuma…",
            "No longer reported by Kuma",
            "Can't read Uptime Kuma",
            "No active monitors",
            "ALL UP · 9 monitors",
            "Status",
            "Response",
            "Certificate",
            "Type",
            "Target",
            " (not valid)",
            " (expires soon)",
            "more above",
            "more below",
            "maintenance",
            "unknown",
        ];
        for s in literals {
            for c in s.chars() {
                for f in [&SEMIBOLD_11, &REGULAR_9] {
                    assert_eq!(f.glyph(c).map(|g| g.ch), Some(c), "{c:?} in {s:?}");
                }
            }
        }
    }

    #[test]
    fn a_selection_past_the_end_is_clamped() {
        let v = View {
            page: Page::List,
            selected: 40,
        }
        .on(Nav::Up, &sample::kuma_all_up());
        assert_eq!(v.selected, 1);
    }
}
