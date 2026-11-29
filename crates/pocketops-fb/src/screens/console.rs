//! CONSOLE: the serial terminal ([`pocketops_core::console::term::Term`]).
//!
//! Two fits for the 80×24 terminal on a 320×170 screen:
//! - [`Fit::Full`]: all 80×24 in the 4×6 font (320×144), tiny but complete;
//! - [`Fit::Zoom`]: a 53×15 window in the 6×10 font that follows the cursor
//!   (left or right half, and the rows around the cursor).
//!
//! The header shows the device and baud rate, `TX` while keys are being
//! sent, and replaces itself with the Ctrl-T menu or the BREAK confirm
//! while either is waiting, so a prompt is never off-screen.

use embedded_graphics::mono_font::iso_8859_1::{FONT_4X6, FONT_6X10};
use embedded_graphics::mono_font::{MonoFont, MonoTextStyle};
use embedded_graphics::pixelcolor::{Rgb565, Rgb888};
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Baseline, Text};
use pocketops_core::console::Outcome;
use pocketops_core::console::keys::Waiting;
use pocketops_core::console::term::{COLS, Cell, ROWS, Term};
use pocketops_core::model::Health;

use crate::assets::SEMIBOLD_11;
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::list;
use crate::ui::text::{self, Align};
use crate::{HEIGHT, WIDTH};

/// How the terminal is fitted to the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fit {
    /// All 80×24 in the 4×6 font.
    Full,
    /// A 53×15 window in the 6×10 font, following the cursor.
    #[default]
    Zoom,
}

impl Fit {
    const fn font(self) -> &'static MonoFont<'static> {
        match self {
            Self::Full => &FONT_4X6,
            Self::Zoom => &FONT_6X10,
        }
    }

    /// Columns and rows of terminal shown.
    #[must_use]
    pub const fn size(self) -> (usize, usize) {
        match self {
            Self::Full => (COLS, ROWS),
            Self::Zoom => (53, 15),
        }
    }
}

// Layout checks at compile time.
const _: () = {
    // Full: 80×24 cells of 4×6 fit under the header exactly.
    assert!(COLS * 4 <= WIDTH as usize);
    assert!(frame::CONTENT_TOP.unsigned_abs() as usize + ROWS * 6 <= HEIGHT as usize);
    // Zoom: 53×15 cells of 6×10.
    assert!(53 * 6 <= WIDTH);
    assert!(frame::CONTENT_TOP.unsigned_abs() + 15 * 10 <= HEIGHT);
};

/// Screen state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct View {
    /// The fit.
    pub fit: Fit,
    /// Lines scrolled back into scrollback (0 = live).
    pub back: usize,
}

impl View {
    /// The view after a session outcome: Zoom toggles the fit, Page scrolls
    /// a screenful (capped at `scrollback`), and anything sent returns to
    /// the live screen (typing while scrolled back would otherwise be
    /// blind).
    #[must_use]
    pub fn on(self, outcome: Outcome, scrollback: usize) -> Self {
        let page = self.fit.size().1;
        match outcome {
            Outcome::Zoom => Self {
                fit: match self.fit {
                    Fit::Full => Fit::Zoom,
                    Fit::Zoom => Fit::Full,
                },
                ..self
            },
            Outcome::Page(true) => Self {
                back: (self.back + page).min(scrollback),
                ..self
            },
            Outcome::Page(false) => Self {
                back: self.back.saturating_sub(page),
                ..self
            },
            Outcome::Sent | Outcome::BreakSent => Self { back: 0, ..self },
            _ => self,
        }
    }
}

/// What the screen has to show.
#[derive(Debug, Clone, Copy)]
pub enum Data<'a> {
    /// The port isn't open; `reason` is a safe [`SerialError`] text.
    ///
    /// [`SerialError`]: pocketops_core::console::serial::SerialError
    Closed {
        /// The configured device.
        device: &'a str,
        /// Why it isn't open.
        reason: &'a str,
    },
    /// An open session.
    Open {
        /// The terminal.
        term: &'a Term,
        /// The configured device.
        device: &'a str,
        /// Baud rate.
        baud: u32,
        /// What the key handler waits for.
        waiting: Waiting,
        /// Keys were sent in the last moment (TX indicator).
        tx: bool,
    },
}

fn rgb(r: u8, g: u8, b: u8) -> Rgb565 {
    Rgb565::from(Rgb888::new(r, g, b))
}

fn normal() -> Rgb565 {
    rgb(200, 200, 200)
}

fn bright() -> Rgb565 {
    rgb(255, 255, 255)
}

/// The device's short name: `ttyUSB0`, or a by-id link's last part.
fn short(device: &str) -> &str {
    device.rsplit('/').next().unwrap_or(device)
}

/// Draw the CONSOLE screen: the U1 top bar (U6) over the terminal grid,
/// which keeps every row (no footer) and its own fixed font. `clock` is
/// shown at the top right.
///
/// # Errors
/// Propagates the draw target's error.
pub fn draw<D>(target: &mut D, clock: &str, data: Data<'_>, view: View) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    Rectangle::new(Point::zero(), Size::new(WIDTH, HEIGHT))
        .into_styled(PrimitiveStyle::with_fill(ui::BG))
        .draw(target)?;
    match data {
        Data::Closed { device, reason } => {
            let title = format!("Console · {}", short(device));
            bar(target, &title, clock, ui::TEXT2)?;
            list::failed(
                target,
                &format!("Can't open {}", short(device)),
                reason,
                Health::Unknown,
                &[("r", "retry")],
            )
        }
        Data::Open {
            term,
            device,
            baud,
            waiting,
            tx,
        } => {
            header(
                target,
                clock,
                device,
                baud,
                waiting,
                tx,
                view.back.min(term.scrollback_len()),
            )?;
            grid(target, term, view)
        }
    }
}

/// The top bar with `title` on the left and `right` in `right_fg`.
fn bar<D>(target: &mut D, title: &str, right: &str, right_fg: Rgb565) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let rw = text::width(&SEMIBOLD_11, right);
    let shown = text::fit(&SEMIBOLD_11, title, 300u32.saturating_sub(rw + 12));
    frame::top_bar(
        target,
        &TopBar {
            title: &shown,
            page: None,
            age: None,
            clock: "",
        },
    )?;
    text::draw(
        target,
        &SEMIBOLD_11,
        right,
        WIDTH.cast_signed() - 6,
        12,
        Align::Right,
        right_fg,
        ui::BG,
    )
    .map(|_| ())
}

/// The top bar while connected: the device and baud rate, and the clock,
/// `back N` while scrolled back, or `TX` (amber) just after keys were sent.
/// After the `^T` prefix it lists the commands; before a break it asks.
fn header<D>(
    target: &mut D,
    clock: &str,
    device: &str,
    baud: u32,
    waiting: Waiting,
    tx: bool,
    back: usize,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let banner = |target: &mut D, fill: Rgb565, label: &str, ink: Rgb565| {
        Rectangle::new(
            Point::zero(),
            Size::new(WIDTH, frame::CONTENT_TOP.unsigned_abs()),
        )
        .into_styled(PrimitiveStyle::with_fill(fill))
        .draw(target)?;
        let shown = text::fit(&SEMIBOLD_11, label, 308);
        text::draw(target, &SEMIBOLD_11, &shown, 6, 12, Align::Left, ink, fill).map(|_| ())
    };
    match waiting {
        Waiting::BreakConfirm => banner(
            target,
            ui_health(Health::Warn),
            "Send a break?  y = yes, any other key = no",
            ui::BG,
        ),
        Waiting::Command => banner(
            target,
            ui::CARD_SEL,
            "^T  q leave · l lock · b break · z zoom",
            ui::TEXT,
        ),
        Waiting::Nothing => {
            let (status, fg) = if back > 0 {
                (format!("back {back}"), ui::MUTED)
            } else if tx {
                ("TX".to_owned(), ui_health(Health::Warn))
            } else {
                (clock.to_owned(), ui::TEXT2)
            };
            let title = format!("Console · {} · {baud}", short(device));
            bar(target, &title, &status, fg)
        }
    }
}

/// The first terminal column and row shown, for `fit` with the cursor at
/// `cursor`: Zoom shows the half of the line the cursor is in, and the rows
/// ending at the cursor's.
const fn origin(fit: Fit, cursor: Option<(usize, usize)>) -> (usize, usize) {
    let (cols, rows) = fit.size();
    match (fit, cursor) {
        (Fit::Full, _) | (Fit::Zoom, None) => (0, ROWS - rows),
        (Fit::Zoom, Some((r, c))) => {
            let col = if c >= cols { COLS - cols } else { 0 };
            let row = (r + 1).saturating_sub(rows);
            (col, row)
        }
    }
}

fn grid<D>(target: &mut D, term: &Term, view: View) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let font = view.fit.font();
    let (cw, ch) = (
        (font.character_size.width + font.character_spacing).cast_signed(),
        font.character_size.height.cast_signed(),
    );
    let (cols, rows) = view.fit.size();
    let live = view.back == 0;
    // Scrolled back: no cursor, and Zoom shows the left half.
    let cursor = if live { term.cursor() } else { None };
    let (first_col, first_row) = if live {
        origin(view.fit, cursor)
    } else {
        (0, ROWS - rows)
    };
    let lines = term.view(view.back);
    let top = frame::CONTENT_TOP;

    for (y, line) in lines.iter().skip(first_row).take(rows).enumerate() {
        let py = top + i32::try_from(y).unwrap_or(0) * ch;
        let cells = &line[first_col..(first_col + cols).min(line.len())];
        // Draw runs of cells with the same attributes.
        let mut start = 0;
        while start < cells.len() {
            let a = cells[start];
            let end = cells[start..]
                .iter()
                .position(|c| c.bold != a.bold || c.reverse != a.reverse)
                .map_or(cells.len(), |n| start + n);
            let run: String = cells[start..end].iter().copied().map(glyph).collect();
            let px = i32::try_from(start).unwrap_or(0) * cw;
            let ink = if a.bold { bright() } else { normal() };
            let (fg, bg) = if a.reverse {
                (ui::BG, Some(ink))
            } else {
                (ink, None)
            };
            if let Some(bg) = bg {
                let w = u32::try_from(end - start).unwrap_or(0) * cw.cast_unsigned();
                Rectangle::new(Point::new(px, py), Size::new(w, ch.cast_unsigned()))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(target)?;
            }
            if run.trim() != "" {
                Text::with_baseline(
                    &run,
                    Point::new(px, py),
                    MonoTextStyle::new(font, fg),
                    Baseline::Top,
                )
                .draw(target)?;
            }
            start = end;
        }
    }

    // Cursor: an underline bar in the warning colour, easy to find.
    if let Some((r, c)) = cursor
        && r >= first_row
        && r < first_row + rows
        && c >= first_col
        && c < first_col + cols
    {
        let px = i32::try_from(c - first_col).unwrap_or(0) * cw;
        let py = top + i32::try_from(r - first_row).unwrap_or(0) * ch + ch - 1;
        Rectangle::new(Point::new(px, py), Size::new(cw.cast_unsigned(), 1))
            .into_styled(PrimitiveStyle::with_fill(ui_health(Health::Warn)))
            .draw(target)?;
    }
    Ok(())
}

/// Latin-1 only (the fonts' range); anything else shows as `?`.
fn glyph(c: Cell) -> char {
    if u32::from(c.ch) <= 0xff && !c.ch.is_control() {
        c.ch
    } else {
        '?'
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_literal_drawn_is_in_the_faces() {
        for s in [
            "Console · ttyUSB0 · 115200",
            "Can't open ttyUSB0",
            "back 12 TX",
            "Send a break?  y = yes, any other key = no",
            "^T  q leave · l lock · b break · z zoom",
            "r retry",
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
    fn zoom_follows_the_cursor() {
        assert_eq!(origin(Fit::Zoom, Some((0, 0))), (0, 0));
        assert_eq!(origin(Fit::Zoom, Some((23, 79))), (COLS - 53, ROWS - 15));
        assert_eq!(origin(Fit::Zoom, Some((14, 52))), (0, 0));
        assert_eq!(origin(Fit::Zoom, Some((15, 53))), (27, 1));
        assert_eq!(origin(Fit::Full, Some((23, 79))), (0, 0));
    }

    #[test]
    fn view_toggles_pages_and_snaps_back_on_typing() {
        let v = View::default();
        assert_eq!(v.fit, Fit::Zoom, "readable by default");
        assert_eq!(v.on(Outcome::Zoom, 0).fit, Fit::Full);
        assert_eq!(v.on(Outcome::Zoom, 0).on(Outcome::Zoom, 0).fit, Fit::Zoom);
        let back = v.on(Outcome::Page(true), 100);
        assert_eq!(back.back, 15);
        assert_eq!(v.on(Outcome::Page(true), 4).back, 4, "capped at scrollback");
        assert_eq!(back.on(Outcome::Page(false), 100).back, 0);
        assert_eq!(
            back.on(Outcome::Sent, 100).back,
            0,
            "typing returns to live"
        );
        assert_eq!(back.on(Outcome::Nothing, 100).back, 15);
    }

    #[test]
    fn only_latin1_glyphs_are_drawn() {
        let c = |ch| Cell { ch, ..Cell::BLANK };
        assert_eq!(glyph(c('é')), 'é');
        assert_eq!(glyph(c('─')), '?');
        assert_eq!(glyph(c('\u{85}')), '?');
    }
}
