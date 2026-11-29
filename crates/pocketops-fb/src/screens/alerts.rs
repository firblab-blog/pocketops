//! ALERTS: every firing Alertmanager alert, worst first, then newest first
//! (the order [`Alerts`] already has). Enter opens the selected alert's
//! detail (name, severity, how long it has been firing, summary); Esc goes
//! back. Drawn in the U1 look on [`crate::ui::list`] (U4).
//!
//! Colours follow [`Severity::health`], the same rule as the HOME badge, so
//! this screen and HOME can never disagree. Informational alerts (for
//! example `Watchdog`) are listed with an outline dot and never coloured.

use std::time::Duration;

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use pocketops_core::adapters::alertmanager::{Alert, Alerts, Severity};
use pocketops_core::model::{AreaStatus, Health};

pub use super::Nav;
use crate::assets::SEMIBOLD_11;
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::list::{self, LEFT, RIGHT};
use crate::ui::text::{self, Align};
use crate::widgets::{self, window};
use crate::{HEIGHT, WIDTH};

/// Row slots below the top bar.
pub const ROWS: usize = list::SLOTS;

/// Identifies the alert a detail page shows. Held by content, not position,
/// so a refresh that adds or resolves alerts can never switch the page to a
/// different alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    name: String,
    severity: Severity,
    starts_at: Option<i64>,
    summary: Option<String>,
}

impl Key {
    fn of(a: &Alert) -> Self {
        Self {
            name: a.name.clone(),
            severity: a.severity,
            starts_at: a.starts_at,
            summary: a.summary.clone(),
        }
    }

    fn matches(&self, a: &Alert) -> bool {
        self.name == a.name
            && self.severity == a.severity
            && self.starts_at == a.starts_at
            && self.summary == a.summary
    }
}

/// Which page is shown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Page {
    /// Alert list.
    #[default]
    List,
    /// One alert.
    Detail(Key),
}

/// Screen state: page and selected row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct View {
    /// Page shown.
    pub page: Page,
    /// Selected alert (index into [`Alerts::alerts`]).
    pub selected: usize,
}

impl View {
    /// The view after `nav`, against the current data.
    #[must_use]
    pub fn on(&self, nav: Nav, alerts: &Alerts) -> Self {
        let v = self.clamped(alerts);
        match (&v.page, nav) {
            (Page::List, Nav::Up) => Self {
                selected: v.selected.saturating_sub(1),
                ..v
            },
            (Page::List, Nav::Down) => Self {
                selected: (v.selected + 1).min(alerts.alerts.len().saturating_sub(1)),
                ..v
            },
            (Page::List, Nav::Enter) => match alerts.alerts.get(v.selected) {
                Some(a) => Self {
                    page: Page::Detail(Key::of(a)),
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

    /// The selection limited to the current data (a refresh can shrink the
    /// list).
    #[must_use]
    pub fn clamped(&self, alerts: &Alerts) -> Self {
        Self {
            page: self.page.clone(),
            selected: self.selected.min(alerts.alerts.len().saturating_sub(1)),
        }
    }
}

/// What the screen has to show.
#[derive(Debug, Clone, Copy)]
pub enum Data<'a> {
    /// No refresh has finished yet.
    Waiting,
    /// The last refresh succeeded.
    Ready(&'a Alerts),
    /// The last refresh failed; from
    /// [`pocketops_core::adapters::alertmanager::area_from_error`].
    Failed(&'a AreaStatus),
}

/// Draw the ALERTS screen: `clock` at the top right, `age` beside it when
/// the data is stale, and `now` (Unix seconds) for alert ages.
///
/// # Errors
/// Propagates the draw target's error.
pub fn draw<D>(
    target: &mut D,
    clock: &str,
    now: i64,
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
    frame::top_bar(
        target,
        &TopBar {
            title: "Alerts",
            page: None,
            age,
            clock,
        },
    )?;
    match data {
        Data::Waiting => {
            list::message(target, "Waiting for Alertmanager…")?;
            frame::footer(target, &[])
        }
        Data::Failed(a) => list::failed(
            target,
            "Can't read Alertmanager",
            &a.summary,
            a.health,
            &[("r", "retry")],
        ),
        Data::Ready(alerts) => {
            let view = view.clamped(alerts);
            match &view.page {
                Page::List => firing(target, now, alerts, view.selected),
                Page::Detail(key) => {
                    if let Some(a) = alerts.alerts.iter().find(|a| key.matches(a)) {
                        detail(target, now, a)
                    } else {
                        list::message(target, "No longer firing")?;
                        frame::footer(target, &[("esc", "back")])
                    }
                }
            }
        }
    }
}

/// How long ago `starts_at` was, if it is not in the future.
fn age(now: i64, starts_at: Option<i64>) -> Option<Duration> {
    let secs = u64::try_from(now.checked_sub(starts_at?)?).ok()?;
    Some(Duration::from_secs(secs))
}

/// [`widgets::fmt_age`], capped at `>999d`.
fn age_text(d: Duration) -> String {
    if d.as_secs() >= 1000 * 86_400 {
        ">999d".to_owned()
    } else {
        widgets::fmt_age(d)
    }
}

fn is_problem(a: &Alert) -> bool {
    a.severity != Severity::Info
}

fn firing<D>(target: &mut D, now: i64, alerts: &Alerts, selected: usize) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let hints = [("⏎", "open"), ("↑↓", "move"), ("r", "refresh")];
    let all = &alerts.alerts;
    let mut slot = 0;
    // Nothing that raises HOME: say so first, so a list of informational
    // alerts can't be mistaken for problems.
    if !all.iter().any(is_problem) {
        list::banner(target, 0, "NONE FIRING", Health::Ok)?;
        slot = 1;
    }
    if all.is_empty() {
        return frame::footer(target, &[("r", "refresh")]);
    }
    let worst = |rows: &[Alert]| {
        rows.iter()
            .filter(|a| is_problem(a))
            .map(|a| a.severity.health())
            .max()
    };
    let w = window(all.len(), ROWS - slot, selected);
    if w.above() > 0 {
        list::more(target, slot, w.above(), "above", worst(&all[..w.start]))?;
        slot += 1;
    }
    for (i, a) in all.iter().enumerate().take(w.end).skip(w.start) {
        row(target, slot, now, a, i == selected)?;
        slot += 1;
    }
    if w.below() > 0 {
        list::more(target, slot, w.below(), "below", worst(&all[w.end..]))?;
    }
    frame::footer(target, &hints)
}

fn row<D>(target: &mut D, slot: usize, now: i64, a: &Alert, selected: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let bg = list::selection(target, slot, selected)?;
    let (dot, outlined, fg) = if is_problem(a) {
        (ui_health(a.severity.health()), false, ui::TEXT)
    } else {
        (ui::MUTED, true, ui::TEXT2)
    };
    list::dot(target, list::dot_at(slot), dot, outlined)?;
    let top = list::row_top(slot) + list::BASELINE;
    let aw = match age(now, a.starts_at) {
        Some(d) => text::draw(
            target,
            &SEMIBOLD_11,
            &age_text(d),
            RIGHT,
            top,
            Align::Right,
            ui::TEXT2,
            bg,
        )?,
        None => 0,
    };
    let name = text::fit(&SEMIBOLD_11, &a.name, list::TEXT_W.saturating_sub(aw + 8));
    text::draw(target, &SEMIBOLD_11, &name, LEFT, top, Align::Left, fg, bg).map(|_| ())
}

fn detail<D>(target: &mut D, now: i64, a: &Alert) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let (dot, outlined, severity) = match a.severity {
        Severity::Critical => (ui_health(Health::Crit), false, "Critical"),
        Severity::Warning => (ui_health(Health::Warn), false, "Warning"),
        Severity::Info => (ui::MUTED, true, "Info"),
    };
    list::dot(target, Point::new(11, 30), dot, outlined)?;
    let mut y = 34;
    // Names are at most 64 characters: two lines always hold them.
    for line in text::wrap(&SEMIBOLD_11, &a.name, list::TEXT_W, 2) {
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
    let when = age(now, a.starts_at).map_or_else(
        || "start time unknown".to_owned(),
        |d| format!("firing for {}", age_text(d)),
    );
    let facts = format!("{severity} · {when}");
    let shown = text::fit(&SEMIBOLD_11, &facts, list::TEXT_W);
    let color = if is_problem(a) { dot } else { ui::TEXT2 };
    text::draw(
        target,
        &SEMIBOLD_11,
        &shown,
        LEFT,
        y,
        Align::Left,
        color,
        ui::BG,
    )?;
    y += 20;
    let lines = usize::try_from((frame::CONTENT_BOTTOM - y + 11) / 14).unwrap_or(0);
    match &a.summary {
        Some(s) => {
            for line in text::wrap(&SEMIBOLD_11, s, list::TEXT_W, lines) {
                text::draw(
                    target,
                    &SEMIBOLD_11,
                    &line,
                    LEFT,
                    y,
                    Align::Left,
                    ui::TEXT2,
                    ui::BG,
                )?;
                y += 14;
            }
        }
        None => {
            text::draw(
                target,
                &SEMIBOLD_11,
                "No summary",
                LEFT,
                y,
                Align::Left,
                ui::MUTED,
                ui::BG,
            )?;
        }
    }
    frame::footer(target, &[("esc", "back")])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;

    #[test]
    fn navigation_stays_in_bounds_and_detail_is_held_by_content() {
        let s = sample::alerts();
        let v = View::default().on(Nav::Up, &s);
        assert_eq!(v.selected, 0);
        let v = (0..50).fold(v, |v, _| v.on(Nav::Down, &s));
        assert_eq!(v.selected, s.alerts.len() - 1);
        let v = View::default().on(Nav::Down, &s).on(Nav::Enter, &s);
        let Page::Detail(key) = &v.page else {
            panic!("detail")
        };
        assert!(key.matches(&s.alerts[1]));
        // Up/Down do nothing on the detail page; Back keeps the selection.
        assert_eq!(v.on(Nav::Down, &s), v);
        assert_eq!(v.on(Nav::Back, &s).page, Page::List);
        assert_eq!(v.on(Nav::Back, &s).selected, 1);
    }

    #[test]
    fn enter_with_no_alerts_stays_put() {
        let empty = Alerts::default();
        assert_eq!(View::default().on(Nav::Enter, &empty), View::default());
    }

    #[test]
    fn ages_in_the_future_or_unknown_are_not_shown() {
        assert_eq!(age(100, Some(40)), Some(Duration::from_mins(1)));
        assert_eq!(age(100, Some(101)), None);
        assert_eq!(age(100, None), None);
        assert_eq!(age(i64::MIN, Some(i64::MAX)), None);
        assert_eq!(age_text(Duration::from_hours(24 * 5000)), ">999d");
        assert_eq!(age_text(Duration::from_hours(24 * 999)), "999d");
    }

    #[test]
    fn every_literal_drawn_is_in_the_faces() {
        let literals = [
            "Alerts",
            "Waiting for Alertmanager…",
            "Can't read Alertmanager",
            "No longer firing",
            "NONE FIRING",
            "Critical · firing for >999d",
            "Warning Info",
            "start time unknown",
            "No summary",
            "more above below",
            "open move refresh back esc retry ⏎↑↓",
        ];
        for s in literals {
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
