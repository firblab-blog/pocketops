//! Pre-rendered type and icons: anti-aliased alpha tables written by
//! `tools/assetgen` from the vendored `JetBrains Mono` (`assets/fonts`) and
//! pocketops' own line icons. Nothing is loaded or rasterized at runtime.

// Written by tools/assetgen; formatting it would make `--check` fail.
#[rustfmt::skip]
mod generated;

pub use generated::*;

/// One rendered character.
#[derive(Debug)]
pub struct Glyph {
    /// The character.
    pub ch: char,
    /// Bitmap width in pixels (0 for blank glyphs such as space).
    pub width: u8,
    /// Bitmap height in pixels.
    pub height: u8,
    /// Left edge of the bitmap relative to the pen position.
    pub x_offset: i8,
    /// Top edge of the bitmap relative to the baseline (negative is up).
    pub y_offset: i8,
    /// How far the pen moves after this glyph.
    pub advance: u8,
    /// Coverage, row-major, 0 (none) to 255 (full); `width * height` bytes.
    pub alpha: &'static [u8],
}

/// A font at one size.
#[derive(Debug)]
pub struct Face {
    /// Nominal size in pixels.
    pub size_px: u8,
    /// Baseline distance from the top of a line.
    pub ascent: u8,
    /// Distance between baselines.
    pub line_height: u8,
    /// Every covered character, in code point order.
    pub glyphs: &'static [Glyph],
}

impl Face {
    /// The glyph for `ch`, or `?` for a character the face doesn't cover.
    #[must_use]
    pub fn glyph(&self, ch: char) -> Option<&Glyph> {
        let find = |c: char| {
            self.glyphs
                .binary_search_by_key(&c, |g| g.ch)
                .ok()
                .map(|i| &self.glyphs[i])
        };
        find(ch).or_else(|| find('?'))
    }
}

/// A square icon.
#[derive(Debug)]
pub struct Icon {
    /// Width and height in pixels.
    pub size: u8,
    /// Coverage, row-major; `size * size` bytes.
    pub alpha: &'static [u8],
}

#[cfg(test)]
mod tests {
    use super::*;

    const FACES: [&Face; 3] = [&SEMIBOLD_11, &REGULAR_9, &BOLD_9];
    const ICONS: [&Icon; 7] = [
        &ICON_SERVER,
        &ICON_PULSE,
        &ICON_BELL,
        &ICON_WHEEL,
        &ICON_PLUG,
        &ICON_TERMINAL,
        &ICON_GEAR,
    ];

    #[test]
    fn faces_cover_printable_ascii_and_latin1() {
        for f in FACES {
            for c in (0x20u32..=0x7E)
                .chain(0xA0..=0xFF)
                .filter_map(char::from_u32)
            {
                assert_eq!(
                    f.glyph(c).map(|g| g.ch),
                    Some(c),
                    "{c:?} at {} px",
                    f.size_px
                );
            }
        }
    }

    #[test]
    fn faces_cover_the_ellipsis_and_the_key_hint_symbols() {
        for f in FACES {
            for c in ['…', '←', '↑', '→', '↓', '⏎'] {
                assert_eq!(
                    f.glyph(c).map(|g| g.ch),
                    Some(c),
                    "{c:?} at {} px",
                    f.size_px
                );
            }
        }
    }

    #[test]
    fn an_uncovered_character_falls_back_to_question_mark() {
        assert_eq!(SEMIBOLD_11.glyph('€').map(|g| g.ch), Some('?'));
    }

    #[test]
    fn every_bitmap_matches_its_box() {
        for f in FACES {
            for g in f.glyphs {
                assert_eq!(
                    g.alpha.len(),
                    usize::from(g.width) * usize::from(g.height),
                    "{:?}",
                    g.ch
                );
            }
            // Monospace: one advance for every character.
            assert!(f.glyphs.iter().all(|g| g.advance == f.glyphs[0].advance));
        }
    }

    #[test]
    fn icons_are_26_px_and_drawn() {
        for i in ICONS {
            assert_eq!(i.size, 26);
            assert_eq!(i.alpha.len(), 26 * 26);
            assert!(
                i.alpha.iter().filter(|a| **a > 128).count() > 40,
                "mostly empty icon"
            );
        }
    }
}
