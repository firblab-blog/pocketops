//! The pieces every redesigned list screen shares (U2's KUMA first, then the
//! U4 detail screens): 18 px rows between the frame's bars, a health dot, the
//! selection bar, a coloured banner row, "N more above/below" lines, and the
//! centred message, failed and meter drawings.
//!
//! Geometry: seven row slots from y = 20, text from x = 20 (after the dot at
//! x = 11), right-aligned text ending at x = 314.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Circle, PrimitiveStyle, Rectangle, RoundedRectangle};
use pocketops_core::model::Health;

use crate::assets::{REGULAR_9, SEMIBOLD_11};
use crate::theme::{ui, ui_health};
use crate::ui::frame;
use crate::ui::text::{self, Align};

/// Row slots between the top bar and the footer.
pub const SLOTS: usize = 7;
/// Height of a row.
pub const ROW_H: i32 = 18;
/// Top of the first row.
pub const FIRST_ROW: i32 = 20;
/// Where row text starts (after the dot).
pub const LEFT: i32 = 20;
/// Where right-aligned row text ends.
pub const RIGHT: i32 = 314;
/// Width available to text that spans a whole row.
pub const TEXT_W: u32 = (RIGHT - LEFT).unsigned_abs();
/// Baseline offset of 11 px text within a row.
pub const BASELINE: i32 = 13;

/// The top of row `slot`.
#[must_use]
pub fn row_top(slot: usize) -> i32 {
    FIRST_ROW + i32::try_from(slot).unwrap_or(0) * ROW_H
}

/// The dot centre for row `slot`.
#[must_use]
pub fn dot_at(slot: usize) -> Point {
    Point::new(11, row_top(slot) + 8)
}

/// A 7 px health dot, filled or (for "not a problem" states such as
/// maintenance, informational or stopped) outlined.
///
/// # Errors
/// Propagates the draw target's error.
pub fn dot<D>(target: &mut D, center: Point, color: Rgb565, outlined: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let style = if outlined {
        PrimitiveStyle::with_stroke(color, 1)
    } else {
        PrimitiveStyle::with_fill(color)
    };
    Circle::with_center(center, 7)
        .into_styled(style)
        .draw(target)
}

/// Draw the selection bar behind row `slot` when `on`; returns the row's
/// background colour either way (text is blended over it).
///
/// # Errors
/// Propagates the draw target's error.
pub fn selection<D>(target: &mut D, slot: usize, on: bool) -> Result<Rgb565, D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    if !on {
        return Ok(ui::BG);
    }
    RoundedRectangle::with_equal_corners(
        Rectangle::new(Point::new(4, row_top(slot)), Size::new(312, 17)),
        Size::new(4, 4),
    )
    .into_styled(PrimitiveStyle::with_fill(ui::CARD_SEL))
    .draw(target)?;
    Ok(ui::CARD_SEL)
}

/// A row that states a conclusion (`ALL UP · 9 monitors`, `NONE FIRING`,
/// `MISMATCH`): a dot and the text, both in the health colour.
///
/// # Errors
/// Propagates the draw target's error.
pub fn banner<D>(target: &mut D, slot: usize, label: &str, health: Health) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let color = ui_health(health);
    dot(target, dot_at(slot), color, false)?;
    let shown = text::fit(&SEMIBOLD_11, label, TEXT_W);
    text::draw(
        target,
        &SEMIBOLD_11,
        &shown,
        LEFT,
        row_top(slot) + BASELINE,
        Align::Left,
        color,
        ui::BG,
    )
    .map(|_| ())
}

/// `N more above` / `N more below`, muted unless a hidden row has a problem,
/// then in the worst hidden row's colour.
///
/// # Errors
/// Propagates the draw target's error.
pub fn more<D>(
    target: &mut D,
    slot: usize,
    n: usize,
    where_: &str,
    worst: Option<Health>,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let color = match worst {
        None | Some(Health::Ok) => ui::MUTED,
        Some(h) => ui_health(h),
    };
    let label = format!("{n} more {where_}");
    text::draw(
        target,
        &REGULAR_9,
        &label,
        LEFT,
        row_top(slot) + 12,
        Align::Left,
        color,
        ui::BG,
    )
    .map(|_| ())
}

/// A one-line message centred in the content area (waiting, empty, gone).
///
/// # Errors
/// Propagates the draw target's error.
pub fn message<D>(target: &mut D, msg: &str) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let shown = text::fit(&SEMIBOLD_11, msg, 300);
    text::draw(
        target,
        &SEMIBOLD_11,
        &shown,
        160,
        90,
        Align::Center,
        ui::TEXT2,
        ui::BG,
    )
    .map(|_| ())
}

/// Why there is no current data: a dot, `title` (for example "Can't read
/// Proxmox"), the reason wrapped at word boundaries, and the footer `hints`.
///
/// # Errors
/// Propagates the draw target's error.
pub fn failed<D>(
    target: &mut D,
    title: &str,
    summary: &str,
    health: Health,
    hints: &[(&str, &str)],
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    dot(target, Point::new(11, 38), ui_health(health), false)?;
    let shown = text::fit(&SEMIBOLD_11, title, TEXT_W);
    text::draw(
        target,
        &SEMIBOLD_11,
        &shown,
        LEFT,
        42,
        Align::Left,
        ui::TEXT,
        ui::BG,
    )?;
    for (i, line) in text::wrap(&SEMIBOLD_11, summary, 294, 4).iter().enumerate() {
        let y = 62 + i32::try_from(i).unwrap_or(0) * 15;
        text::draw(
            target,
            &SEMIBOLD_11,
            line,
            LEFT,
            y,
            Align::Left,
            ui::TEXT2,
            ui::BG,
        )?;
    }
    frame::footer(target, hints)
}

/// A meter in a row whose top is `top`: a 9 px `label` over a 3 px bar `w`
/// wide from `x`, filled to `fraction` (none: an empty track) in `color`.
///
/// # Errors
/// Propagates the draw target's error.
#[allow(clippy::too_many_arguments)]
pub fn meter<D>(
    target: &mut D,
    x: i32,
    top: i32,
    w: u32,
    label: &str,
    fraction: Option<f64>,
    color: Rgb565,
    bg: Rgb565,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let shown = text::fit(&REGULAR_9, label, w);
    text::draw(
        target,
        &REGULAR_9,
        &shown,
        x,
        top + 9,
        Align::Left,
        ui::TEXT2,
        bg,
    )?;
    let bar = Point::new(x, top + 12);
    Rectangle::new(bar, Size::new(w, 3))
        .into_styled(PrimitiveStyle::with_fill(ui::LINE))
        .draw(target)?;
    let filled = fraction.map_or(0, |f| {
        // `f` is clamped to 0..=1, so the product fits in u32.
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let px = (f.clamp(0.0, 1.0) * f64::from(w)).round() as u32;
        px
    });
    if filled > 0 {
        Rectangle::new(bar, Size::new(filled, 3))
            .into_styled(PrimitiveStyle::with_fill(color))
            .draw(target)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use embedded_graphics_simulator::SimulatorDisplay;

    #[test]
    fn the_last_row_ends_above_the_footer() {
        assert!(row_top(SLOTS - 1) + ROW_H <= frame::CONTENT_BOTTOM);
        assert_eq!(row_top(0), frame::CONTENT_TOP + 2);
    }

    #[test]
    fn a_meter_fills_in_proportion_and_never_past_its_width() {
        let filled = |f: Option<f64>| {
            let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(320, 170));
            meter(&mut d, 10, 20, 50, "", f, ui::ACCENT, ui::BG).unwrap();
            (0..320)
                .filter(|x| d.get_pixel(Point::new(*x, 32)) == ui::ACCENT)
                .count()
        };
        assert_eq!(filled(None), 0);
        assert_eq!(filled(Some(0.5)), 25);
        assert_eq!(filled(Some(7.0)), 50);
        assert_eq!(filled(Some(-1.0)), 0);
    }
}
