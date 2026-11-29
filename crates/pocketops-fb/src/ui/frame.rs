//! The frame every redesigned screen shares: a top bar (title, page dots,
//! data age, clock) and a footer of key hints. Measurements follow the
//! approved spike (`docs/superpowers/specs/assets/2026-11-21-home-spike.html`).

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Circle, PrimitiveStyle, Rectangle, RoundedRectangle};

use crate::assets::{BOLD_9, REGULAR_9, SEMIBOLD_11};
use crate::theme::ui;
use crate::ui::text::{self, Align};
use crate::{HEIGHT, WIDTH};

/// First row below the top bar's separator.
pub const CONTENT_TOP: i32 = 18;
/// The footer's separator row (content stays above it).
pub const CONTENT_BOTTOM: i32 = 156;

const MARGIN: i32 = 6;
const RIGHT: i32 = 320 - MARGIN;
const BAR_BASELINE: i32 = 12;
const FOOTER_BASELINE: i32 = 167;
/// Most hints a footer shows.
const MAX_HINTS: usize = 3;

/// What the top bar shows.
#[derive(Debug, Clone, Copy)]
pub struct TopBar<'a> {
    /// Left: the app or screen name.
    pub title: &'a str,
    /// Middle: (current page, page count), 0-based; dots only when there
    /// is more than one page.
    pub page: Option<(usize, usize)>,
    /// Right of centre: how old the data is, only when it is stale.
    pub age: Option<&'a str>,
    /// Right: the clock.
    pub clock: &'a str,
}

fn hline<D>(target: &mut D, y: i32) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    Rectangle::new(Point::new(0, y), Size::new(WIDTH, 1))
        .into_styled(PrimitiveStyle::with_fill(ui::LINE))
        .draw(target)
}

/// Draw the top bar and its separator.
///
/// # Errors
/// Propagates the draw target's error.
pub fn top_bar<D>(target: &mut D, bar: &TopBar) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    text::draw(
        target,
        &SEMIBOLD_11,
        bar.title,
        MARGIN,
        BAR_BASELINE,
        Align::Left,
        ui::TEXT2,
        ui::BG,
    )?;
    if let Some((current, count)) = bar.page.filter(|(_, n)| *n > 1) {
        let count = i32::try_from(count.min(12)).unwrap_or(12);
        let first = 160 - (count - 1) * 4;
        for i in 0..count {
            let on = usize::try_from(i).is_ok_and(|i| i == current);
            Circle::with_center(Point::new(first + i * 8, 8), 5)
                .into_styled(PrimitiveStyle::with_fill(if on {
                    ui::TEXT
                } else {
                    ui::MUTED
                }))
                .draw(target)?;
        }
    }
    if let Some(age) = bar.age {
        text::draw(
            target,
            &REGULAR_9,
            age,
            270,
            BAR_BASELINE,
            Align::Right,
            ui::MUTED,
            ui::BG,
        )?;
    }
    text::draw(
        target,
        &SEMIBOLD_11,
        bar.clock,
        RIGHT,
        BAR_BASELINE,
        Align::Right,
        ui::TEXT2,
        ui::BG,
    )?;
    hline(target, CONTENT_TOP - 1)
}

/// Draw the footer's separator and up to three key hints, each a keycap
/// and a word; hints that don't fit are cut.
///
/// # Errors
/// Propagates the draw target's error.
pub fn footer<D>(target: &mut D, hints: &[(&str, &str)]) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    hline(target, CONTENT_BOTTOM)?;
    let mut x = MARGIN;
    for (key, word) in hints.iter().take(MAX_HINTS) {
        // A pixel between glyphs: `←↑↓→` at 9 px is unreadable without it.
        let glyphs = i32::try_from(key.chars().count()).unwrap_or(1);
        let text_w = i32::try_from(text::width(&BOLD_9, key)).unwrap_or(0) + (glyphs - 1).max(0);
        let key_w = text_w + 6;
        if x + key_w > RIGHT {
            break;
        }
        RoundedRectangle::with_equal_corners(
            Rectangle::new(Point::new(x, 159), Size::new(key_w.unsigned_abs(), 10)),
            Size::new(2, 2),
        )
        .into_styled(PrimitiveStyle::with_fill(ui::KEYCAP))
        .draw(target)?;
        let mut pen = x + 3;
        for c in key.chars() {
            let mut buf = [0u8; 4];
            let w = text::draw(
                target,
                &BOLD_9,
                c.encode_utf8(&mut buf),
                pen,
                FOOTER_BASELINE,
                Align::Left,
                ui::TEXT,
                ui::KEYCAP,
            )?;
            pen += i32::try_from(w).unwrap_or(0) + 1;
        }
        x += key_w + 3;
        let room = u32::try_from(RIGHT - x).unwrap_or(0);
        let shown = text::fit(&REGULAR_9, word, room);
        let w = text::draw(
            target,
            &REGULAR_9,
            &shown,
            x,
            FOOTER_BASELINE,
            Align::Left,
            ui::TEXT2,
            ui::BG,
        )?;
        x += i32::try_from(w).unwrap_or(0) + 9;
    }
    // The frame is drawn on a 320×170 screen.
    debug_assert_eq!((WIDTH, HEIGHT), (320, 170));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use embedded_graphics_simulator::SimulatorDisplay;

    fn footer_of(hints: &[(&str, &str)]) -> SimulatorDisplay<Rgb565> {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(320, 170));
        footer(&mut d, hints).unwrap();
        d
    }

    #[test]
    fn footer_draws_at_most_three_hints() {
        let three = [("⏎", "open"), ("←↑↓→", "move"), ("L", "lock")];
        let four = [
            ("⏎", "open"),
            ("←↑↓→", "move"),
            ("L", "lock"),
            ("s", "setup"),
        ];
        assert_eq!(footer_of(&three), footer_of(&four));
    }

    /// The keycap's width: from its leftmost to its rightmost
    /// keycap-coloured pixel.
    fn cap_width(hints: &[(&str, &str)]) -> u32 {
        let d = footer_of(hints);
        let xs: Vec<i32> = (0..320)
            .filter(|x| (159..169).any(|y| d.get_pixel(Point::new(*x, y)) == ui::KEYCAP))
            .collect();
        u32::try_from(xs.last().unwrap_or(&0) - xs.first().unwrap_or(&0) + 1).unwrap_or(0)
    }

    #[test]
    fn glyphs_on_a_multi_character_key_get_a_pixel_between_them() {
        let arrows = "←↑↓→";
        assert_eq!(
            cap_width(&[(arrows, "")]),
            text::width(&BOLD_9, arrows) + 6 + 3
        );
        assert_eq!(cap_width(&[("r", "")]), text::width(&BOLD_9, "r") + 6);
    }

    #[test]
    fn content_sits_between_the_bars() {
        assert_eq!((CONTENT_TOP, CONTENT_BOTTOM), (18, 156));
    }
}
