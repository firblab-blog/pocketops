//! PROXMOX: one row per node with CPU, memory and root-disk meters, followed
//! by any storage that needs attention. Enter opens the selected node's
//! guests (VMs and containers); Esc goes back. Drawn in the U1 look on
//! [`crate::ui::list`] (U4).
//!
//! Colours follow the same rules as the HOME badge
//! ([`Node::health`], [`ProxmoxStatus::storage_health`]), so this screen and
//! HOME can never disagree. CPU is shown but not judged.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use pocketops_core::adapters::proxmox::{
    Guest, GuestState, Node, NodeState, ProxmoxStatus, Storage, Usage,
};
use pocketops_core::model::{AreaStatus, Health};

pub use super::Nav;
use crate::assets::{REGULAR_9, SEMIBOLD_11};
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::list::{self, LEFT, RIGHT};
use crate::ui::text::{self, Align};
use crate::widgets::window;
use crate::{HEIGHT, WIDTH};

/// Row slots below the top bar.
pub const ROWS: usize = list::SLOTS;
/// Room for a node or storage name.
const NAME_W: u32 = 84;
const GAP: i32 = 6;
/// Where the meters start.
const METERS_X: i32 = LEFT + NAME_W.cast_signed() + GAP;
/// Width of each of the three node meters.
const METER_W: u32 = ((RIGHT - METERS_X - 2 * GAP) / 3).cast_unsigned();
/// Widest a title may be (the age and clock sit to its right).
const TITLE_W: u32 = 190;

// Layout check at compile time: three meters and their gaps end at RIGHT.
const _: () = assert!(METERS_X + 3 * METER_W.cast_signed() + 2 * GAP <= RIGHT);

/// Which page is shown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Page {
    /// Node list.
    #[default]
    Nodes,
    /// Guests of the named node. Held by name, not position, so a refresh
    /// that adds or removes nodes cannot switch to another node's guests.
    Guests(String),
}

/// Screen state: page and selected rows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct View {
    /// Page shown.
    pub page: Page,
    /// Selected node (index into [`ProxmoxStatus::nodes`]).
    pub node: usize,
    /// Selected guest on the guests page.
    pub guest: usize,
}

fn last(len: usize) -> usize {
    len.saturating_sub(1)
}

impl View {
    /// The view after `nav`, against the current data.
    #[must_use]
    pub fn on(&self, nav: Nav, status: &ProxmoxStatus) -> Self {
        let v = self.clamped(status);
        match (&v.page, nav) {
            (Page::Nodes, Nav::Up) => Self {
                node: v.node.saturating_sub(1),
                ..v
            },
            (Page::Nodes, Nav::Down) => Self {
                node: (v.node + 1).min(last(status.nodes.len())),
                ..v
            },
            (Page::Nodes, Nav::Enter) => match status.nodes.get(v.node) {
                Some(n) => Self {
                    page: Page::Guests(n.name.clone()),
                    guest: 0,
                    ..v
                },
                None => v,
            },
            (Page::Guests(_), Nav::Up) => Self {
                guest: v.guest.saturating_sub(1),
                ..v
            },
            (Page::Guests(name), Nav::Down) => {
                let count = status.guests_on(name).count();
                Self {
                    guest: (v.guest + 1).min(last(count)),
                    ..v
                }
            }
            (Page::Guests(_), Nav::Back) => Self {
                page: Page::Nodes,
                ..v
            },
            _ => v,
        }
    }

    /// Indices limited to the current data (a refresh can shrink lists).
    #[must_use]
    pub fn clamped(&self, status: &ProxmoxStatus) -> Self {
        let guest = match &self.page {
            Page::Nodes => self.guest,
            Page::Guests(name) => self.guest.min(last(status.guests_on(name).count())),
        };
        Self {
            page: self.page.clone(),
            node: self.node.min(last(status.nodes.len())),
            guest,
        }
    }
}

/// What the screen has to show.
#[derive(Debug, Clone, Copy)]
pub enum Data<'a> {
    /// No refresh has finished yet.
    Waiting,
    /// The last refresh succeeded.
    Ready(&'a ProxmoxStatus),
    /// The last refresh failed; from
    /// [`pocketops_core::adapters::proxmox::area_from_error`].
    Failed(&'a AreaStatus),
}

/// Draw the PROXMOX screen: `clock` at the top right, `age` beside it when
/// the data is stale.
///
/// # Errors
/// Propagates the draw target's error.
pub fn draw<D>(
    target: &mut D,
    clock: &str,
    data: Data<'_>,
    view: &View,
    age: Option<&str>,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    Rectangle::new(Point::zero(), Size::new(WIDTH, HEIGHT))
        .into_styled(PrimitiveStyle::with_fill(ui::BG))
        .draw(target)?;
    let bar = |title| TopBar {
        title,
        page: None,
        age,
        clock,
    };
    match data {
        Data::Waiting => {
            frame::top_bar(target, &bar("Proxmox"))?;
            list::message(target, "Waiting for Proxmox…")?;
            frame::footer(target, &[])
        }
        Data::Failed(a) => {
            frame::top_bar(target, &bar("Proxmox"))?;
            list::failed(
                target,
                "Can't read Proxmox",
                &a.summary,
                a.health,
                &[("r", "retry")],
            )
        }
        Data::Ready(status) => {
            let view = view.clamped(status);
            match &view.page {
                Page::Nodes => {
                    frame::top_bar(target, &bar("Proxmox"))?;
                    nodes(target, status, view.node)
                }
                Page::Guests(name) => {
                    let full = format!("Proxmox » {name}");
                    let title = text::fit(&SEMIBOLD_11, &full, TITLE_W);
                    frame::top_bar(
                        target,
                        &TopBar {
                            title: &title,
                            page: None,
                            age,
                            clock,
                        },
                    )?;
                    guests(target, status, name, view.guest)
                }
            }
        }
    }
}

enum Row<'a> {
    Node(&'a Node),
    Storage(&'a Storage),
}

fn pct(f: f64) -> String {
    format!("{:.0}%", f * 100.0)
}

/// A row's name in 11 px, fitted to [`NAME_W`].
fn name<D>(target: &mut D, slot: usize, s: &str, fg: Rgb565, bg: Rgb565) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let shown = text::fit(&SEMIBOLD_11, s, NAME_W);
    text::draw(
        target,
        &SEMIBOLD_11,
        &shown,
        LEFT,
        list::row_top(slot) + list::BASELINE,
        Align::Left,
        fg,
        bg,
    )
    .map(|_| ())
}

fn nodes<D>(target: &mut D, status: &ProxmoxStatus, selected: usize) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    if status.nodes.is_empty() {
        list::message(target, "No nodes reported")?;
        return frame::footer(target, &[("r", "refresh")]);
    }
    let rows: Vec<Row> = status
        .nodes
        .iter()
        .map(Row::Node)
        .chain(status.storage_problems().map(Row::Storage))
        .collect();
    let health = |r: &Row| match r {
        Row::Node(n) => n.health(),
        Row::Storage(s) => status.storage_health(s),
    };
    let w = window(rows.len(), ROWS, selected);
    let mut slot = 0;
    if w.above() > 0 {
        let worst = rows[..w.start].iter().map(health).max();
        list::more(target, slot, w.above(), "above", worst)?;
        slot += 1;
    }
    for (i, row) in rows.iter().enumerate().take(w.end).skip(w.start) {
        match row {
            Row::Node(n) => node_row(target, slot, n, i == selected)?,
            Row::Storage(s) => storage_row(target, slot, s, status.storage_health(s))?,
        }
        slot += 1;
    }
    if w.below() > 0 {
        let worst = rows[w.end..].iter().map(health).max();
        list::more(target, slot, w.below(), "below", worst)?;
    }
    frame::footer(target, &[("⏎", "guests"), ("↑↓", "move"), ("r", "refresh")])
}

fn node_row<D>(target: &mut D, slot: usize, n: &Node, selected: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let bg = list::selection(target, slot, selected)?;
    let health = n.health();
    list::dot(target, list::dot_at(slot), ui_health(health), false)?;
    let fg = if health == Health::Unknown {
        ui::TEXT2
    } else {
        ui::TEXT
    };
    name(target, slot, &n.name, fg, bg)?;
    let top = list::row_top(slot);
    let state = match n.state {
        NodeState::Offline => Some(("offline", Health::Crit)),
        NodeState::Unknown => Some(("status unknown", Health::Unknown)),
        NodeState::Online => None,
    };
    if let Some((label, h)) = state {
        return text::draw(
            target,
            &SEMIBOLD_11,
            label,
            METERS_X,
            top + list::BASELINE,
            Align::Left,
            ui_health(h),
            bg,
        )
        .map(|_| ());
    }
    let step = METER_W.cast_signed() + GAP;
    let cpu = n.cpu;
    list::meter(
        target,
        METERS_X,
        top,
        METER_W,
        &format!("cpu {}", cpu.map_or_else(|| "?".into(), pct)),
        cpu,
        ui::ACCENT,
        bg,
    )?;
    for (k, (label, usage)) in [("mem", n.mem), ("root", n.disk)].into_iter().enumerate() {
        let x = METERS_X + step * (i32::try_from(k).unwrap_or(0) + 1);
        list::meter(
            target,
            x,
            top,
            METER_W,
            &format!(
                "{label} {}",
                usage.map_or_else(|| "?".into(), |u| pct(u.fraction()))
            ),
            usage.map(Usage::fraction),
            ui_health(usage.map_or(Health::Ok, Usage::health)),
            bg,
        )?;
    }
    Ok(())
}

fn storage_row<D>(target: &mut D, slot: usize, s: &Storage, health: Health) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    list::dot(target, list::dot_at(slot), ui_health(health), false)?;
    name(target, slot, &s.name, ui::TEXT, ui::BG)?;
    let (label, fraction) = match s.usage {
        _ if !s.available => (format!("unavailable on {}", s.node), None),
        Some(u) => (
            format!("{} used on {}", pct(u.fraction()), s.node),
            Some(u.fraction()),
        ),
        None => (format!("on {}", s.node), None),
    };
    list::meter(
        target,
        METERS_X,
        list::row_top(slot),
        (RIGHT - METERS_X).cast_unsigned(),
        &label,
        fraction,
        ui_health(health),
        ui::BG,
    )
}

fn guests<D>(
    target: &mut D,
    status: &ProxmoxStatus,
    node: &str,
    selected: usize,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let back = [("esc", "back")];
    if !status.nodes.iter().any(|n| n.name == node) {
        list::message(target, "Node no longer reported")?;
        return frame::footer(target, &back);
    }
    let all: Vec<&Guest> = status.guests_on(node).collect();
    if all.is_empty() {
        list::message(target, "No VMs or containers")?;
        return frame::footer(target, &back);
    }
    let w = window(all.len(), ROWS, selected);
    let mut slot = 0;
    if w.above() > 0 {
        list::more(target, slot, w.above(), "above", None)?;
        slot += 1;
    }
    for (i, g) in all.iter().enumerate().take(w.end).skip(w.start) {
        guest_row(target, slot, g, i == selected)?;
        slot += 1;
    }
    if w.below() > 0 {
        list::more(target, slot, w.below(), "below", None)?;
    }
    frame::footer(target, &[("↑↓", "move"), ("esc", "back")])
}

fn guest_row<D>(target: &mut D, slot: usize, g: &Guest, selected: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let bg = list::selection(target, slot, selected)?;
    let (dot, outlined, stats) = match g.state {
        GuestState::Running => (
            ui_health(Health::Ok),
            false,
            format!(
                "cpu {} mem {}",
                g.cpu.map_or_else(|| "?".into(), pct),
                g.mem.map_or_else(|| "?".into(), |m| pct(m.fraction()))
            ),
        ),
        // Stopped is often intentional: an outline, not a warning colour.
        GuestState::Stopped => (ui::MUTED, true, "stopped".to_owned()),
        GuestState::Paused => (ui_health(Health::Warn), false, "paused".to_owned()),
        GuestState::Other => (ui_health(Health::Unknown), false, "unknown".to_owned()),
    };
    list::dot(target, list::dot_at(slot), dot, outlined)?;
    let top = list::row_top(slot);
    let sw = text::draw(
        target,
        &REGULAR_9,
        &stats,
        RIGHT,
        top + 12,
        Align::Right,
        ui::TEXT2,
        bg,
    )?;
    let fg = if g.state == GuestState::Running {
        ui::TEXT
    } else {
        ui::TEXT2
    };
    let room = list::TEXT_W.saturating_sub(sw + 8);
    let full = format!("{} {}", g.vmid, g.name);
    let label = text::fit(&SEMIBOLD_11, &full, room);
    text::draw(
        target,
        &SEMIBOLD_11,
        &label,
        LEFT,
        top + list::BASELINE,
        Align::Left,
        fg,
        bg,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;

    #[test]
    fn navigation_moves_within_bounds_and_opens_guests_by_name() {
        let s = sample::proxmox();
        let v = View::default();
        assert_eq!(v.on(Nav::Up, &s).node, 0);
        let v = (0..10).fold(v, |v, _| v.on(Nav::Down, &s));
        assert_eq!(v.node, s.nodes.len() - 1);
        let v = View::default().on(Nav::Enter, &s);
        assert_eq!(v.page, Page::Guests(s.nodes[0].name.clone()));
        let v = (0..50).fold(v, |v, _| v.on(Nav::Down, &s));
        assert_eq!(v.guest, s.guests_on(&s.nodes[0].name).count() - 1);
        assert_eq!(v.on(Nav::Back, &s).page, Page::Nodes);
    }

    #[test]
    fn every_literal_drawn_is_in_the_faces() {
        let literals = [
            "Proxmox » pve-01",
            "Waiting for Proxmox…",
            "Can't read Proxmox",
            "No nodes reported",
            "Node no longer reported",
            "No VMs or containers",
            "offline",
            "status unknown",
            "cpu 100% mem ?",
            "root 93% used on unavailable",
            "stopped paused unknown",
            "more above below",
            "guests move refresh back esc retry ⏎↑↓",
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
    fn enter_with_no_nodes_stays_put_and_refresh_shrink_is_clamped() {
        let empty = ProxmoxStatus::default();
        assert_eq!(View::default().on(Nav::Enter, &empty), View::default());
        let v = View {
            page: Page::Nodes,
            node: 99,
            guest: 0,
        };
        assert_eq!(v.clamped(&sample::proxmox()).node, 3);
    }
}
