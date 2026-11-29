//! UNLOCK: PIN or passphrase entry, shown at start and after locking, in the
//! U1 look (U6). Draws an [`unlock::View`], which never contains the typed
//! characters, only how many there are.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{
    Circle, PrimitiveStyle, PrimitiveStyleBuilder, Rectangle, RoundedRectangle, StrokeAlignment,
};
use pocketops_core::model::Health;
use pocketops_core::unlock::{self, Message};

use crate::assets::{REGULAR_9, SEMIBOLD_11};
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::text::{self, Align};
use crate::widgets;
use crate::{HEIGHT, WIDTH};

const BOX_W: u32 = 288;
const BOX_H: u32 = 30;
const BOX_LEFT: i32 = (WIDTH - BOX_W).cast_signed() / 2;
const BOX_TOP: i32 = 52;
/// Distance between dot centres.
const DOT_STEP: i32 = 10;
/// Dots that fit in the input box.
pub const MAX_MASKS: usize = 26;

// Layout check at compile time: the dots fit inside the box.
const _: () = assert!(MAX_MASKS * DOT_STEP.unsigned_abs() as usize <= BOX_W as usize - 16);

/// What the box shows for `typed` characters: that many dots, capped at
/// [`MAX_MASKS`], and whether more were typed (a `+` after the dots).
#[must_use]
pub fn masks(typed: usize) -> (usize, bool) {
    if typed <= MAX_MASKS {
        (typed, false)
    } else {
        (MAX_MASKS - 1, true)
    }
}

fn centred<D>(
    target: &mut D,
    face: &crate::assets::Face,
    s: &str,
    baseline: i32,
    fg: Rgb565,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let shown = text::fit(face, s, 300);
    text::draw(
        target,
        face,
        &shown,
        160,
        baseline,
        Align::Center,
        fg,
        ui::BG,
    )
    .map(|_| ())
}

fn frame_top<D>(target: &mut D, clock: &str) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    Rectangle::new(Point::zero(), Size::new(WIDTH, HEIGHT))
        .into_styled(PrimitiveStyle::with_fill(ui::BG))
        .draw(target)?;
    frame::top_bar(
        target,
        &TopBar {
            title: "pocketops",
            page: None,
            age: None,
            clock,
        },
    )
}

/// Draw the unlock screen, `clock` at the top right.
///
/// # Errors
/// Propagates the draw target's error.
pub fn draw<D>(target: &mut D, view: &unlock::View, clock: &str) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    frame_top(target, clock)?;
    centred(
        target,
        &SEMIBOLD_11,
        "Enter your PIN or passphrase",
        40,
        ui::TEXT2,
    )?;

    let waiting = view.wait.is_some();
    let shape = RoundedRectangle::with_equal_corners(
        Rectangle::new(Point::new(BOX_LEFT, BOX_TOP), Size::new(BOX_W, BOX_H)),
        Size::new(6, 6),
    );
    shape
        .into_styled(PrimitiveStyle::with_fill(ui::CARD))
        .draw(target)?;
    shape
        .into_styled(
            PrimitiveStyleBuilder::new()
                .stroke_color(if waiting { ui::LINE } else { ui::ACCENT })
                .stroke_width(1)
                .stroke_alignment(StrokeAlignment::Inside)
                .build(),
        )
        .draw(target)?;
    let (dots, more) = masks(view.typed);
    let count = i32::try_from(dots).unwrap_or(0) + i32::from(more);
    let first = 160 - (count - 1) * DOT_STEP / 2;
    let mid = BOX_TOP + BOX_H.cast_signed() / 2;
    for i in 0..i32::try_from(dots).unwrap_or(0) {
        Circle::with_center(Point::new(first + i * DOT_STEP, mid), 7)
            .into_styled(PrimitiveStyle::with_fill(ui::TEXT))
            .draw(target)?;
    }
    if more {
        let x = first + i32::try_from(dots).unwrap_or(0) * DOT_STEP;
        text::draw(
            target,
            &SEMIBOLD_11,
            "+",
            x,
            mid + 4,
            Align::Center,
            ui::TEXT,
            ui::CARD,
        )?;
    }

    match &view.message {
        Message::Prompt => {}
        Message::Wrong { failures } => {
            centred(
                target,
                &SEMIBOLD_11,
                "Wrong PIN or passphrase",
                104,
                ui_health(Health::Crit),
            )?;
            if *failures > 1 {
                let count = format!("{failures} failed attempts");
                centred(target, &REGULAR_9, &count, 118, ui::TEXT2)?;
            }
        }
        Message::Error(e) => {
            for (i, l) in (0i32..).zip(text::wrap(&REGULAR_9, e, 300, 3)) {
                centred(
                    target,
                    &REGULAR_9,
                    &l,
                    104 + i * 12,
                    ui_health(Health::Warn),
                )?;
            }
        }
    }
    if let Some(wait) = view.wait {
        let line = format!("Try again in {}", widgets::fmt_age(wait));
        centred(target, &SEMIBOLD_11, &line, 142, ui_health(Health::Warn))?;
    }
    frame::footer(
        target,
        &[("⏎", "unlock"), ("esc", "clear"), ("tab", "forgot?")],
    )
}

/// The moment between Enter and the store opening (Argon2id takes a few
/// seconds on the device).
///
/// # Errors
/// Propagates the draw target's error.
pub fn draw_unlocking<D>(target: &mut D, clock: &str) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    frame_top(target, clock)?;
    centred(target, &SEMIBOLD_11, "Unlocking…", 90, ui::TEXT2)?;
    frame::footer(target, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_cap_with_a_plus() {
        assert_eq!(masks(0), (0, false));
        assert_eq!(masks(4), (4, false));
        assert_eq!(masks(MAX_MASKS), (MAX_MASKS, false));
        assert_eq!(masks(MAX_MASKS + 10), (MAX_MASKS - 1, true));
    }

    #[test]
    fn every_literal_drawn_is_in_the_faces() {
        for s in [
            "pocketops",
            "Enter your PIN or passphrase",
            "Wrong PIN or passphrase",
            "12 failed attempts",
            "Try again in 5m",
            "Unlocking…",
            "+ unlock clear esc tab forgot? ⏎",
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
