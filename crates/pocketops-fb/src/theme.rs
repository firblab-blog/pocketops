//! Colours. One place to tune the look for the small LCD: the U1 palette
//! ([`ui`], [`ui_health`]) for the screens, and the older colours the app
//! icon ([`crate::icon`]) still draws with.

use embedded_graphics::pixelcolor::{Rgb565, Rgb888};
use pocketops_core::model::Health;

fn rgb(r: u8, g: u8, b: u8) -> Rgb565 {
    Rgb565::from(Rgb888::new(r, g, b))
}

/// Header bar background.
#[must_use]
pub fn header_bg() -> Rgb565 {
    rgb(30, 34, 42)
}

/// Secondary text (row labels, header subtitle).
#[must_use]
pub fn muted() -> Rgb565 {
    rgb(140, 150, 165)
}

/// Colour for a health state. `Unknown` is grey, never green.
#[must_use]
pub fn health(h: Health) -> Rgb565 {
    match h {
        Health::Ok => rgb(0, 200, 83),
        Health::Warn => rgb(255, 171, 0),
        Health::Crit => rgb(255, 61, 61),
        Health::Unknown => rgb(110, 110, 110),
    }
}

/// An 8-bit-per-channel colour as RGB565, rounded the way
/// `Rgb565::from(Rgb888)` rounds, usable in constants.
#[allow(clippy::cast_possible_truncation)] // (v * max + 127) / 255 <= max
const fn rgb_const(r: u8, g: u8, b: u8) -> Rgb565 {
    const fn scale(v: u8, max: u16) -> u8 {
        ((v as u16 * max + 127) / 255) as u8
    }
    Rgb565::new(scale(r, 31), scale(g, 63), scale(b, 31))
}

/// The new visual foundation's palette (U1, the HOME launcher spec): dark
/// background, three text levels and one accent. Every screen draws with
/// it since U6.
pub mod ui {
    use super::{Rgb565, rgb_const};

    /// Screen background.
    pub const BG: Rgb565 = rgb_const(0x0b, 0x0f, 0x14);
    /// A tile or card.
    pub const CARD: Rgb565 = rgb_const(0x15, 0x1b, 0x23);
    /// The selected tile.
    pub const CARD_SEL: Rgb565 = rgb_const(0x1d, 0x27, 0x33);
    /// Separator lines.
    pub const LINE: Rgb565 = rgb_const(0x26, 0x30, 0x40);
    /// The selection outline.
    pub const ACCENT: Rgb565 = rgb_const(0x4a, 0xa3, 0xff);
    /// Primary text.
    pub const TEXT: Rgb565 = rgb_const(0xe6, 0xed, 0xf3);
    /// Secondary text.
    pub const TEXT2: Rgb565 = rgb_const(0x9a, 0xa7, 0xb4);
    /// Quiet text (ages, hints).
    pub const MUTED: Rgb565 = rgb_const(0x5c, 0x67, 0x73);
    /// Key-hint keycap background.
    pub const KEYCAP: Rgb565 = rgb_const(0x2a, 0x34, 0x42);
}

/// The new palette's colour for a health state. `Unknown` is grey, never
/// green.
#[must_use]
pub const fn ui_health(h: Health) -> Rgb565 {
    match h {
        Health::Ok => rgb_const(0x3f, 0xb9, 0x50),
        Health::Warn => rgb_const(0xd2, 0x99, 0x22),
        Health::Crit => rgb_const(0xf8, 0x51, 0x49),
        Health::Unknown => rgb_const(0x6e, 0x76, 0x81),
    }
}

#[cfg(test)]
#[allow(clippy::unreadable_literal)] // colours read best as #rrggbb
mod tests {
    use super::*;

    fn hex(v: u32) -> Rgb565 {
        let [_, r, g, b] = v.to_be_bytes();
        rgb(r, g, b)
    }

    #[test]
    fn ui_tokens_are_the_spec_palette() {
        assert_eq!(ui::BG, hex(0x0b0f14));
        assert_eq!(ui::CARD, hex(0x151b23));
        assert_eq!(ui::CARD_SEL, hex(0x1d2733));
        assert_eq!(ui::LINE, hex(0x263040));
        assert_eq!(ui::ACCENT, hex(0x4aa3ff));
        assert_eq!(ui::TEXT, hex(0xe6edf3));
        assert_eq!(ui::TEXT2, hex(0x9aa7b4));
        assert_eq!(ui::MUTED, hex(0x5c6773));
    }

    #[test]
    fn ui_health_colours_and_unknown_is_never_ok() {
        assert_eq!(ui_health(Health::Ok), hex(0x3fb950));
        assert_eq!(ui_health(Health::Warn), hex(0xd29922));
        assert_eq!(ui_health(Health::Crit), hex(0xf85149));
        assert_eq!(ui_health(Health::Unknown), hex(0x6e7681));
        assert_ne!(ui_health(Health::Unknown), ui_health(Health::Ok));
    }
}
