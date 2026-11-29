//! PORTCHECK: the result of the last port check
//! ([`pocketops_core::portcheck::verdict::Report`]) as one row per line,
//! under a verdict banner. Enter opens the selected line in full (reach
//! results are often longer than a row); Esc goes back.
//!
//! A check takes a few seconds (probes wait for answers), so while one runs
//! the banner says so and the previous result stays visible.
//!
//! Marks: pass green, warn amber, fail red, unknown grey, info an outlined
//! grey dot. The banner only says the port matches when something was
//! actually compared; without an expected map the screen says that instead.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use pocketops_core::model::Health;
use pocketops_core::portcheck::verdict::{Line, Mark, Report, Topic};

pub use super::Nav;
use crate::assets::SEMIBOLD_11;
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::list::{self, LEFT};
use crate::ui::text::{self, Align};
use crate::widgets::window;
use crate::{HEIGHT, WIDTH};

/// Row slots below the top bar.
pub const ROWS: usize = list::SLOTS;
/// Room for a line's topic (`GATEWAY`, or a reach target's name).
const TOPIC_W: u32 = 64;
/// Where a line's text starts.
const TEXT_X: i32 = LEFT + TOPIC_W.cast_signed() + 8;
/// Widest a title may be (the age and clock sit to its right).
const TITLE_W: u32 = 190;

/// Which page is shown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Page {
    /// All lines.
    #[default]
    List,
    /// One line, held by its topic so a new check can't switch it to
    /// another line.
    Detail(Topic),
}

/// Screen state: page and selected line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct View {
    /// Page shown.
    pub page: Page,
    /// Selected line (index into [`Report::lines`]).
    pub selected: usize,
}

impl View {
    /// The view after `nav`, against the report on screen.
    #[must_use]
    pub fn on(&self, nav: Nav, report: &Report) -> Self {
        let v = self.clamped(report);
        let last = report.lines.len().saturating_sub(1);
        match (&v.page, nav) {
            (Page::List, Nav::Up) => Self {
                selected: v.selected.saturating_sub(1),
                ..v
            },
            (Page::List, Nav::Down) => Self {
                selected: (v.selected + 1).min(last),
                ..v
            },
            (Page::List, Nav::Enter) => match report.lines.get(v.selected) {
                Some(l) => Self {
                    page: Page::Detail(l.topic.clone()),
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

    /// The selection limited to the report (a new check can have fewer
    /// lines).
    #[must_use]
    pub fn clamped(&self, report: &Report) -> Self {
        Self {
            page: self.page.clone(),
            selected: self.selected.min(report.lines.len().saturating_sub(1)),
        }
    }
}

/// What the screen has to show.
#[derive(Debug, Clone, Copy)]
pub enum Data<'a> {
    /// No check has run yet.
    Idle,
    /// A check is running; the previous result, if any, stays visible.
    Checking(Option<&'a Report>),
    /// The last check's result.
    Ready(&'a Report),
}

/// Draw the PORTCHECK screen: `clock` at the top right, `age` beside it
/// when the data is stale.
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
    let top_bar = |target: &mut D, title: &str| {
        frame::top_bar(
            target,
            &TopBar {
                title,
                page: None,
                age,
                clock,
            },
        )
    };
    let (report, checking) = match data {
        Data::Idle => {
            top_bar(target, "Portcheck")?;
            list::message(target, "No check yet")?;
            text::draw(
                target,
                &SEMIBOLD_11,
                "check this switch port",
                160,
                108,
                Align::Center,
                ui::MUTED,
                ui::BG,
            )?;
            return frame::footer(target, &[("r", "check")]);
        }
        Data::Checking(None) => {
            top_bar(target, "Portcheck")?;
            list::message(target, "Checking…")?;
            return frame::footer(target, &[]);
        }
        Data::Checking(Some(r)) => (r, true),
        Data::Ready(r) => (r, false),
    };
    let view = view.clamped(report);
    match &view.page {
        Page::List => {
            let full = report
                .port_label
                .as_ref()
                .map_or_else(|| "Portcheck".to_owned(), |l| format!("Portcheck » {l}"));
            top_bar(target, &text::fit(&SEMIBOLD_11, &full, TITLE_W))?;
            lines(target, report, checking, view.selected)
        }
        Page::Detail(topic) => {
            top_bar(target, "Portcheck")?;
            if let Some(l) = report.lines.iter().find(|l| l.topic == *topic) {
                detail(target, l)
            } else {
                list::message(target, "Not in the latest check")?;
                frame::footer(target, &[("esc", "back")])
            }
        }
    }
}

/// Banner text and colour for a finished check.
fn verdict(report: &Report) -> Option<(&'static str, Health)> {
    if !report.compared() {
        return None;
    }
    Some(match report.worst() {
        Health::Ok => ("MATCHES THE MAP", Health::Ok),
        Health::Warn => ("CHECK THE WARNINGS", Health::Warn),
        Health::Crit => ("MISMATCH", Health::Crit),
        Health::Unknown => ("INCOMPLETE", Health::Unknown),
    })
}

/// A mark's dot colour, whether the dot is outlined (info: not a problem),
/// and the colour of the line's text.
fn style(mark: Mark) -> (Rgb565, bool, Rgb565) {
    match mark.health() {
        None => (ui::MUTED, true, ui::TEXT),
        Some(Health::Unknown) => (ui_health(Health::Unknown), false, ui::TEXT2),
        Some(h) => (ui_health(h), false, ui::TEXT),
    }
}

fn lines<D>(
    target: &mut D,
    report: &Report,
    checking: bool,
    selected: usize,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    // First slot: what the check concluded (or that one is running, or
    // that there was nothing to compare with).
    if checking {
        list::banner(target, 0, "CHECKING…", Health::Unknown)?;
    } else if let Some((label, health)) = verdict(report) {
        list::banner(target, 0, label, health)?;
    } else {
        text::draw(
            target,
            &SEMIBOLD_11,
            "No expected map to compare with",
            LEFT,
            list::row_top(0) + list::BASELINE,
            Align::Left,
            ui::TEXT2,
            ui::BG,
        )?;
    }
    let all = &report.lines;
    let worst = |hidden: &[Line]| hidden.iter().filter_map(|l| l.mark.health()).max();
    let w = window(all.len(), ROWS - 1, selected);
    let mut slot = 1;
    if w.above() > 0 {
        list::more(target, slot, w.above(), "above", worst(&all[..w.start]))?;
        slot += 1;
    }
    for (i, l) in all.iter().enumerate().take(w.end).skip(w.start) {
        row(target, slot, l, i == selected)?;
        slot += 1;
    }
    if w.below() > 0 {
        list::more(target, slot, w.below(), "below", worst(&all[w.end..]))?;
    }
    if all.is_empty() {
        frame::footer(target, &[("r", "check")])
    } else {
        frame::footer(target, &[("⏎", "open"), ("↑↓", "move"), ("r", "check")])
    }
}

fn row<D>(target: &mut D, slot: usize, l: &Line, selected: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let bg = list::selection(target, slot, selected)?;
    let (dot, outlined, fg) = style(l.mark);
    list::dot(target, list::dot_at(slot), dot, outlined)?;
    let y = list::row_top(slot) + list::BASELINE;
    let topic = text::fit(&SEMIBOLD_11, l.topic.label(), TOPIC_W);
    text::draw(
        target,
        &SEMIBOLD_11,
        &topic,
        LEFT,
        y,
        Align::Left,
        ui::TEXT2,
        bg,
    )?;
    let room = (list::RIGHT - TEXT_X).cast_unsigned();
    let shown = text::fit(&SEMIBOLD_11, &l.text, room);
    text::draw(target, &SEMIBOLD_11, &shown, TEXT_X, y, Align::Left, fg, bg).map(|_| ())
}

fn detail<D>(target: &mut D, l: &Line) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let (dot, outlined, _) = style(l.mark);
    list::dot(target, Point::new(11, 30), dot, outlined)?;
    let word = match l.mark {
        Mark::Pass => "Pass",
        Mark::Warn => "Warning",
        Mark::Fail => "Fail",
        Mark::Unknown => "Not checked",
        Mark::Info => "Info",
    };
    let mut y = 34;
    // The topic in full (reach names can be long), then what was found.
    let head = format!("{} · {word}", l.topic.label());
    for line in text::wrap(&SEMIBOLD_11, &head, list::TEXT_W, 2) {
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
    let lines = usize::try_from((frame::CONTENT_BOTTOM - y + 11) / 14).unwrap_or(0);
    for line in text::wrap(&SEMIBOLD_11, &l.text, list::TEXT_W, lines) {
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
    frame::footer(target, &[("esc", "back")])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;

    #[test]
    fn navigation_stays_in_bounds_and_detail_is_held_by_topic() {
        let r = sample::portcheck();
        let v = (0..50).fold(View::default(), |v, _| v.on(Nav::Down, &r));
        assert_eq!(v.selected, r.lines.len() - 1);
        let v = View::default().on(Nav::Down, &r).on(Nav::Enter, &r);
        assert_eq!(v.page, Page::Detail(r.lines[1].topic.clone()));
        assert_eq!(v.on(Nav::Up, &r), v);
        assert_eq!(v.on(Nav::Back, &r).page, Page::List);
        assert_eq!(
            View::default().on(Nav::Enter, &Report::default()),
            View::default()
        );
    }

    #[test]
    fn every_literal_drawn_is_in_the_faces() {
        for s in [
            "Portcheck » eth0",
            "No check yet",
            "check this switch port",
            "Checking…",
            "CHECKING…",
            "Not in the latest check",
            "MATCHES THE MAP CHECK WARNINGS MISMATCH INCOMPLETE",
            "No expected map to compare with",
            "Pass · Warning Fail Not checked Info",
            "more above below open move check back esc ⏎↑↓",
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

    #[test]
    fn the_banner_never_claims_a_match_without_a_comparison() {
        assert_eq!(verdict(&sample::portcheck_no_map()), None);
        assert_eq!(
            verdict(&sample::portcheck_ok()),
            Some(("MATCHES THE MAP", Health::Ok))
        );
        assert_eq!(
            verdict(&sample::portcheck()).map(|v| v.1),
            Some(Health::Crit)
        );
    }
}
