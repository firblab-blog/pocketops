//! HOME as a launcher (U3): a summary line, then a 3×2 grid of tiles, one
//! per thing pocketops can show with this setup, each with its icon, label
//! and health badge. Measurements follow the approved spike
//! (`docs/superpowers/specs/assets/2026-11-21-home-spike.html`).

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{
    Circle, PrimitiveStyle, PrimitiveStyleBuilder, Rectangle, RoundedRectangle, StrokeAlignment,
};
use pocketops_core::config::Screen;
use pocketops_core::launcher::{Badge, COLS, Grid, PER_PAGE, Tile};
use pocketops_core::model::Health;

use crate::assets::{
    BOLD_9, ICON_BELL, ICON_GEAR, ICON_PLUG, ICON_PULSE, ICON_SERVER, ICON_TERMINAL, ICON_WHEEL,
    Icon, SEMIBOLD_11,
};
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::text::{self, Align};
use crate::{HEIGHT, WIDTH};

/// One tile to draw.
#[derive(Debug, Clone, Copy)]
pub struct HomeTile<'a> {
    /// Its icon.
    pub icon: &'static Icon,
    /// Its label.
    pub label: &'a str,
    /// Its health badge, if it has one.
    pub badge: Option<Badge>,
}

/// The icon and label for a tile.
#[must_use]
pub fn icon_for(tile: Tile) -> (&'static Icon, &'static str) {
    match tile {
        Tile::Setup => (&ICON_GEAR, "Setup"),
        Tile::Screen(s) => match s {
            Screen::Proxmox => (&ICON_SERVER, "Proxmox"),
            Screen::Kuma => (&ICON_PULSE, "Kuma"),
            Screen::Alerts => (&ICON_BELL, "Alerts"),
            Screen::K8s => (&ICON_WHEEL, "K8s"),
            Screen::Portcheck => (&ICON_PLUG, "Portcheck"),
            Screen::Console => (&ICON_TERMINAL, "Console"),
            Screen::Home => (&ICON_GEAR, "Home"),
        },
    }
}

const GRID_X: i32 = 6;
const GRID_Y: i32 = 38;
const TILE_W: u32 = 100;
const TILE_H: u32 = 56;
const GAP: i32 = 4;
/// Counts above this show as `999+`.
const MAX_SHOWN: u32 = 999;

fn count_text(n: u32) -> String {
    if n > MAX_SHOWN {
        format!("{MAX_SHOWN}+")
    } else {
        n.to_string()
    }
}

/// The width of a count pill for `n` (at least 14 px; `999+` at most).
#[must_use]
pub fn pill_width(n: u32) -> u32 {
    (text::width(&BOLD_9, &count_text(n)) + 8).max(14)
}

fn fill(color: Rgb565) -> PrimitiveStyle<Rgb565> {
    PrimitiveStyle::with_fill(color)
}

/// Draw HOME: `tiles` in grid order, the selection in `grid`, the summary
/// line (its dot's health and text), the data age when stale, and the clock.
///
/// # Errors
/// Propagates the draw target's error.
pub fn draw<D>(
    target: &mut D,
    tiles: &[HomeTile],
    grid: Grid,
    summary: (Health, &str),
    age: Option<&str>,
    clock: &str,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    Rectangle::new(Point::zero(), Size::new(WIDTH, HEIGHT))
        .into_styled(fill(ui::BG))
        .draw(target)?;
    let page = (grid.page(), grid.pages());
    frame::top_bar(
        target,
        &TopBar {
            title: "pocketops",
            page: Some(page),
            age,
            clock,
        },
    )?;

    let (health, line) = summary;
    Circle::with_center(Point::new(10, 27), 7)
        .into_styled(fill(ui_health(health)))
        .draw(target)?;
    let shown = text::fit(&SEMIBOLD_11, line, 295);
    let color = if health == Health::Ok {
        ui::TEXT2
    } else {
        ui::TEXT
    };
    text::draw(
        target,
        &SEMIBOLD_11,
        &shown,
        19,
        31,
        Align::Left,
        color,
        ui::BG,
    )?;

    let first = page.0 * PER_PAGE;
    for (i, t) in tiles.iter().enumerate().skip(first).take(PER_PAGE) {
        let slot = i - first;
        let col = i32::try_from(slot % COLS).unwrap_or(0);
        let row = i32::try_from(slot / COLS).unwrap_or(0);
        let x = GRID_X + col * (TILE_W.cast_signed() + GAP);
        let y = GRID_Y + row * (TILE_H.cast_signed() + GAP);
        draw_tile(target, t, Point::new(x, y), i == grid.selected())?;
    }

    frame::footer(target, &[("⏎", "open"), ("←↑↓→", "move"), ("L", "lock")])
}

fn draw_tile<D>(target: &mut D, t: &HomeTile, at: Point, selected: bool) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let card = if selected { ui::CARD_SEL } else { ui::CARD };
    let shape = RoundedRectangle::with_equal_corners(
        Rectangle::new(at, Size::new(TILE_W, TILE_H)),
        Size::new(6, 6),
    );
    shape.into_styled(fill(card)).draw(target)?;
    if selected {
        let outline = PrimitiveStyleBuilder::new()
            .stroke_color(ui::ACCENT)
            .stroke_width(1)
            .stroke_alignment(StrokeAlignment::Inside)
            .build();
        shape.into_styled(outline).draw(target)?;
    }
    let fg = if selected { ui::TEXT } else { ui::TEXT2 };
    let w = TILE_W.cast_signed();
    let icon_x = at.x + w / 2 - i32::from(t.icon.size) / 2;
    text::icon(target, t.icon, icon_x, at.y + 7, fg, card)?;
    let label = text::fit(&SEMIBOLD_11, t.label, TILE_W - 8);
    text::draw(
        target,
        &SEMIBOLD_11,
        &label,
        at.x + w / 2,
        at.y + 48,
        Align::Center,
        fg,
        card,
    )?;
    if let Some(b) = t.badge {
        draw_badge(target, b, at)?;
    }
    Ok(())
}

fn draw_badge<D>(target: &mut D, b: Badge, tile: Point) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let color = ui_health(b.health);
    let right = tile.x + TILE_W.cast_signed() - 5;
    match b
        .count
        .filter(|_| matches!(b.health, Health::Warn | Health::Crit))
    {
        Some(n) => {
            let pw = pill_width(n);
            let left = right - pw.cast_signed();
            RoundedRectangle::with_equal_corners(
                Rectangle::new(Point::new(left, tile.y + 5), Size::new(pw, 13)),
                Size::new(6, 6),
            )
            .into_styled(fill(color))
            .draw(target)?;
            let label = count_text(n);
            let mid = left + pw.cast_signed() / 2;
            text::draw(
                target,
                &BOLD_9,
                &label,
                mid,
                tile.y + 15,
                Align::Center,
                ui::BG,
                color,
            )?;
        }
        None => {
            Circle::with_center(Point::new(right - 6, tile.y + 11), 9)
                .into_styled(fill(color))
                .draw(target)?;
        }
    }
    Ok(())
}
