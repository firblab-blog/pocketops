//! K8S: one row per configured `k8s.rows` query (for example Ready nodes,
//! pods not running, days until a certificate expires), judged by
//! [`pocketops_core::adapters::prometheus::row_area`] exactly like a HOME
//! row. Up/Down move the selection when the rows don't fit.
//!
//! Each row is its own query, so one failing query shows as one Unknown row
//! with its reason while the others keep working.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use pocketops_core::model::{AreaStatus, Health};

pub use super::Nav;
use crate::assets::SEMIBOLD_11;
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::list::{self, LEFT, RIGHT};
use crate::ui::text::{self, Align};
use crate::widgets::window;
use crate::{HEIGHT, WIDTH};

/// Row slots below the top bar.
pub const ROWS: usize = list::SLOTS;
/// Room for a row's label.
const LABEL_W: u32 = 96;
/// Where the value starts.
const VALUE_X: i32 = LEFT + LABEL_W.cast_signed() + 8;

/// Screen state: the selected row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct View {
    /// Selected row (index into the rows).
    pub selected: usize,
}

impl View {
    /// The view after `nav` with `len` rows. Enter and Back do nothing.
    #[must_use]
    pub fn on(self, nav: Nav, len: usize) -> Self {
        let selected = self.clamped(len).selected;
        match nav {
            Nav::Up => Self {
                selected: selected.saturating_sub(1),
            },
            Nav::Down => Self {
                selected: (selected + 1).min(len.saturating_sub(1)),
            },
            Nav::Enter | Nav::Back => Self { selected },
        }
    }

    /// The selection limited to `len` rows (a config reload can shrink
    /// them).
    #[must_use]
    pub fn clamped(self, len: usize) -> Self {
        Self {
            selected: self.selected.min(len.saturating_sub(1)),
        }
    }
}

/// What the screen has to show.
#[derive(Debug, Clone, Copy)]
pub enum Data<'a> {
    /// No refresh has finished yet.
    Waiting,
    /// One entry per configured row, in config order.
    Ready(&'a [AreaStatus]),
}

/// Draw the K8S screen: `clock` at the top right, `age` beside it when the
/// data is stale.
///
/// # Errors
/// Propagates the draw target's error.
pub fn draw<D>(
    target: &mut D,
    clock: &str,
    data: Data<'_>,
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
            title: "K8s",
            page: None,
            age,
            clock,
        },
    )?;
    let rows = match data {
        Data::Waiting => {
            list::message(target, "Waiting for Prometheus…")?;
            return frame::footer(target, &[]);
        }
        Data::Ready(rows) => rows,
    };
    if rows.is_empty() {
        list::message(target, "No rows configured")?;
        text::draw(
            target,
            &SEMIBOLD_11,
            "add k8s.rows to the config",
            160,
            108,
            Align::Center,
            ui::MUTED,
            ui::BG,
        )?;
        return frame::footer(target, &[]);
    }
    let scrolls = rows.len() > ROWS;
    let selected = view.clamped(rows.len()).selected;
    let w = window(rows.len(), ROWS, selected);
    let worst = |hidden: &[AreaStatus]| hidden.iter().map(|a| a.health).max();
    let mut slot = 0;
    if w.above() > 0 {
        list::more(target, slot, w.above(), "above", worst(&rows[..w.start]))?;
        slot += 1;
    }
    for (i, area) in rows.iter().enumerate().take(w.end).skip(w.start) {
        // Highlight only when scrolling is possible: with every row on
        // screen a cursor would suggest Enter does something.
        row(target, slot, area, scrolls && i == selected)?;
        slot += 1;
    }
    if w.below() > 0 {
        list::more(target, slot, w.below(), "below", worst(&rows[w.end..]))?;
    }
    if scrolls {
        frame::footer(target, &[("↑↓", "move"), ("r", "refresh")])
    } else {
        frame::footer(target, &[("r", "refresh")])
    }
}

fn row<D>(target: &mut D, slot: usize, area: &AreaStatus, selected: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let bg = list::selection(target, slot, selected)?;
    list::dot(target, list::dot_at(slot), ui_health(area.health), false)?;
    let y = list::row_top(slot) + list::BASELINE;
    let label = text::fit(&SEMIBOLD_11, &area.label, LABEL_W);
    text::draw(
        target,
        &SEMIBOLD_11,
        &label,
        LEFT,
        y,
        Align::Left,
        ui::TEXT,
        bg,
    )?;
    let unknown = area.health == Health::Unknown;
    let room = (RIGHT - VALUE_X).cast_unsigned();
    let metric = text::fit(&SEMIBOLD_11, &area.metric, room);
    let mw = text::draw(
        target,
        &SEMIBOLD_11,
        &metric,
        VALUE_X,
        y,
        Align::Left,
        if unknown { ui::TEXT2 } else { ui::TEXT },
        bg,
    )?;
    if area.summary.is_empty() {
        return Ok(());
    }
    let gap = if area.metric.is_empty() { 0 } else { 10 };
    let x = VALUE_X + i32::try_from(mw).unwrap_or(0) + gap;
    let summary = text::fit(&SEMIBOLD_11, &area.summary, room.saturating_sub(mw + 10));
    text::draw(
        target,
        &SEMIBOLD_11,
        &summary,
        x,
        y,
        Align::Left,
        ui::TEXT2,
        bg,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_stays_in_bounds() {
        assert_eq!(View::default().on(Nav::Up, 3).selected, 0);
        let v = (0..10).fold(View::default(), |v, _| v.on(Nav::Down, 3));
        assert_eq!(v.selected, 2);
        assert_eq!(v.on(Nav::Enter, 3), v);
        assert_eq!(v.clamped(1).selected, 0);
        assert_eq!(View::default().on(Nav::Down, 0).selected, 0);
    }

    #[test]
    fn every_literal_drawn_is_in_the_faces() {
        for s in [
            "K8s",
            "Waiting for Prometheus…",
            "No rows configured",
            "add k8s.rows to the config",
            "more above below move refresh ↑↓",
        ] {
            for c in s.chars() {
                assert_eq!(
                    SEMIBOLD_11.glyph(c).map(|g| g.ch),
                    Some(c),
                    "{c:?} in {s:?}"
                );
            }
        }
    }
}
