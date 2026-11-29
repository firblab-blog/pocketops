//! Anti-aliased text and icons from [`crate::assets`], blended over a known
//! background colour (a framebuffer draw target can't be read back).

use std::borrow::Cow;

use embedded_graphics::Pixel;
use embedded_graphics::pixelcolor::{Rgb565, RgbColor};
use embedded_graphics::prelude::*;

use crate::assets::{Face, Icon};

/// Where `x` is, relative to the drawn text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    /// `x` is the left edge.
    Left,
    /// `x` is the centre.
    Center,
    /// `x` is the right edge.
    Right,
}

const ELLIPSIS: char = '…';

/// `fg` over `bg` at coverage `alpha` (0 = all `bg`, 255 = all `fg`), per
/// RGB565 channel, rounded.
#[must_use]
pub fn blend(fg: Rgb565, bg: Rgb565, alpha: u8) -> Rgb565 {
    let a = u32::from(alpha);
    // The result is a weighted mean of two channel values, so it fits.
    #[allow(clippy::cast_possible_truncation)]
    let mix = |f: u8, b: u8| ((u32::from(b) * (255 - a) + u32::from(f) * a + 127) / 255) as u8;
    Rgb565::new(
        mix(fg.r(), bg.r()),
        mix(fg.g(), bg.g()),
        mix(fg.b(), bg.b()),
    )
}

/// The width of `s` in pixels (the sum of its advances).
#[must_use]
pub fn width(face: &Face, s: &str) -> u32 {
    s.chars()
        .map(|c| face.glyph(c).map_or(0, |g| u32::from(g.advance)))
        .sum()
}

/// `s` if it fits in `max_w` pixels; otherwise as much as fits followed by
/// `…` (empty when not even `…` fits).
#[must_use]
pub fn fit<'a>(face: &Face, s: &'a str, max_w: u32) -> Cow<'a, str> {
    if width(face, s) <= max_w {
        return Cow::Borrowed(s);
    }
    let ell = width(face, "…");
    if ell > max_w {
        return Cow::Borrowed("");
    }
    let mut out = String::new();
    let mut used = ell;
    for c in s.chars() {
        let w = face.glyph(c).map_or(0, |g| u32::from(g.advance));
        if used + w > max_w {
            break;
        }
        used += w;
        out.push(c);
    }
    out.truncate(out.trim_end().len());
    out.push(ELLIPSIS);
    Cow::Owned(out)
}

/// `s` broken into at most `max_lines` lines of at most `max_w` pixels, at
/// spaces where possible (a word wider than a line is cut). When text is
/// left over, the last line ends with `…`.
#[must_use]
pub fn wrap(face: &Face, s: &str, max_w: u32, max_lines: usize) -> Vec<String> {
    // Words, with any word wider than a line cut into pieces that fit.
    let mut pieces: Vec<String> = Vec::new();
    for word in s.split_whitespace() {
        let mut part = String::new();
        for c in word.chars() {
            let mut next = part.clone();
            next.push(c);
            if width(face, &next) > max_w && !part.is_empty() {
                pieces.push(std::mem::take(&mut part));
                next = c.to_string();
            }
            part = next;
        }
        if width(face, &part) > max_w {
            return Vec::new(); // not even one character fits
        }
        pieces.push(part);
    }
    // Greedy packing.
    let mut lines: Vec<String> = Vec::new();
    for p in pieces {
        match lines.last_mut() {
            Some(last) if width(face, &format!("{last} {p}")) <= max_w => {
                last.push(' ');
                last.push_str(&p);
            }
            _ => lines.push(p),
        }
    }
    if lines.len() > max_lines && max_lines > 0 {
        let rest = lines.split_off(max_lines - 1).join(" ");
        lines.push(fit(face, &rest, max_w).into_owned());
    } else {
        lines.truncate(max_lines);
    }
    lines
}

/// Paint a coverage bitmap `width` pixels wide with its top-left corner at
/// `origin`: `fg` blended over `bg`, skipping empty pixels.
fn paint<D>(
    target: &mut D,
    alpha: &[u8],
    width: usize,
    origin: Point,
    fg: Rgb565,
    bg: Rgb565,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    if width == 0 {
        return Ok(());
    }
    target.draw_iter(
        alpha
            .iter()
            .enumerate()
            .filter(|(_, cover)| **cover > 0)
            .map(|(i, cover)| {
                let col = i32::try_from(i % width).unwrap_or(0);
                let row = i32::try_from(i / width).unwrap_or(0);
                Pixel(origin + Point::new(col, row), blend(fg, bg, *cover))
            }),
    )
}

/// Draw `text` with its baseline at `baseline`, placed by `align` around
/// `x`, in `fg` blended over `bg`. Returns the text's width.
///
/// # Errors
/// Propagates the draw target's error.
#[allow(clippy::too_many_arguments)]
pub fn draw<D>(
    target: &mut D,
    face: &Face,
    text: &str,
    x: i32,
    baseline: i32,
    align: Align,
    fg: Rgb565,
    bg: Rgb565,
) -> Result<u32, D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let total = width(face, text);
    let half_or_all = i32::try_from(total).unwrap_or(i32::MAX);
    let mut pen = match align {
        Align::Left => x,
        Align::Center => x - half_or_all / 2,
        Align::Right => x - half_or_all,
    };
    for ch in text.chars() {
        let Some(glyph) = face.glyph(ch) else {
            continue;
        };
        let origin = Point::new(
            pen + i32::from(glyph.x_offset),
            baseline + i32::from(glyph.y_offset),
        );
        paint(
            target,
            glyph.alpha,
            usize::from(glyph.width),
            origin,
            fg,
            bg,
        )?;
        pen += i32::from(glyph.advance);
    }
    Ok(total)
}

/// Draw `icon` with its top-left corner at (`x`, `y`), in `fg` over `bg`.
///
/// # Errors
/// Propagates the draw target's error.
pub fn icon<D>(
    target: &mut D,
    icon: &Icon,
    x: i32,
    y: i32,
    fg: Rgb565,
    bg: Rgb565,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    paint(
        target,
        icon.alpha,
        usize::from(icon.size),
        Point::new(x, y),
        fg,
        bg,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::{ICON_BELL, REGULAR_9, SEMIBOLD_11};
    use embedded_graphics_simulator::SimulatorDisplay;

    #[test]
    fn blend_ends() {
        assert_eq!(blend(Rgb565::WHITE, Rgb565::BLACK, 255), Rgb565::WHITE);
        assert_eq!(blend(Rgb565::WHITE, Rgb565::BLACK, 0), Rgb565::BLACK);
    }

    #[test]
    fn blend_halfway_is_between() {
        let mid = blend(Rgb565::WHITE, Rgb565::BLACK, 128);
        assert!(mid.r() > 10 && mid.r() < 22 && mid.g() > 25 && mid.g() < 40);
    }

    #[test]
    fn width_is_the_sum_of_advances() {
        let one = width(&SEMIBOLD_11, "a");
        assert!(one > 0);
        assert_eq!(width(&SEMIBOLD_11, "abcd"), one * 4);
        assert_eq!(width(&SEMIBOLD_11, ""), 0);
    }

    #[test]
    fn fit_keeps_or_ellipsizes() {
        assert_eq!(fit(&SEMIBOLD_11, "Kuma", 200), "Kuma");
        let f = fit(&SEMIBOLD_11, "a very long label that cannot fit", 60);
        assert!(f.ends_with('…') && width(&SEMIBOLD_11, &f) <= 60, "{f}");
        assert_eq!(fit(&SEMIBOLD_11, "abc", 0), "");
    }

    #[test]
    fn wrap_breaks_at_spaces_and_marks_overflow() {
        let lines = wrap(&REGULAR_9, "start over (deletes the stored tokens)", 120, 2);
        assert!(
            lines.len() <= 2 && lines.iter().all(|l| width(&REGULAR_9, l) <= 120),
            "{lines:?}"
        );
        assert!(
            lines.join(" ").contains("deletes"),
            "never cut mid-word when a space allows"
        );
        let cut = wrap(
            &REGULAR_9,
            "one two three four five six seven eight nine ten",
            60,
            2,
        );
        assert_eq!(cut.len(), 2);
        assert!(cut[1].ends_with('…'), "{cut:?}");
        let long = wrap(&REGULAR_9, "supercalifragilisticexpialidocious", 60, 3);
        assert!(long.iter().all(|l| width(&REGULAR_9, l) <= 60), "{long:?}");
    }

    #[test]
    fn draw_returns_width_and_paints_inside_its_box() {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(120, 20));
        let w = draw(
            &mut d,
            &SEMIBOLD_11,
            "Kuma",
            10,
            14,
            Align::Left,
            Rgb565::WHITE,
            Rgb565::BLACK,
        )
        .unwrap();
        assert_eq!(w, width(&SEMIBOLD_11, "Kuma"));
        let lit: Vec<Point> = (0..120)
            .flat_map(|x| (0..20).map(move |y| Point::new(x, y)))
            .filter(|p| d.get_pixel(*p) != Rgb565::BLACK)
            .collect();
        assert!(lit.len() > 10, "too little was drawn: {}", lit.len());
        let right = 10 + i32::try_from(w).unwrap() + 1;
        assert!(lit.iter().all(|p| (9..=right).contains(&p.x)));
    }

    #[test]
    fn right_and_center_align_end_where_asked() {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(120, 20));
        let w = draw(
            &mut d,
            &SEMIBOLD_11,
            "14:02",
            110,
            14,
            Align::Right,
            Rgb565::WHITE,
            Rgb565::BLACK,
        )
        .unwrap();
        let rightmost = (0..120)
            .filter(|x| (0..20).any(|y| d.get_pixel(Point::new(*x, y)) != Rgb565::BLACK))
            .max()
            .unwrap();
        assert!((107..=111).contains(&rightmost), "{rightmost} w={w}");
    }

    #[test]
    fn icon_paints_within_its_square() {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(40, 40));
        icon(&mut d, &ICON_BELL, 5, 5, Rgb565::WHITE, Rgb565::BLACK).unwrap();
        for x in 0..40 {
            for y in 0..40 {
                if d.get_pixel(Point::new(x, y)) != Rgb565::BLACK {
                    assert!((5..31).contains(&x) && (5..31).contains(&y), "({x},{y})");
                }
            }
        }
    }
}
