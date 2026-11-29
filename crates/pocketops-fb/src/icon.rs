//! The launcher icon: 100×100 RGBA with a transparent background, the size
//! and format most CardputerZero launcher icons use
//! (`docs/device-cardputer-zero.md`). Drawn from the app's own theme (a
//! dark tile with three status rows) and encoded with a minimal PNG writer,
//! so the committed `packaging/pocketops.png` is reproducible from source:
//!
//! ```bash
//! cargo run -p pocketops-fb --example icon -- packaging/pocketops.png
//! ```

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Circle, PrimitiveStyle, Rectangle, RoundedRectangle};

use crate::theme;
use pocketops_core::model::Health;

/// Icon width and height.
pub const SIZE: u32 = 100;

/// An RGBA canvas; untouched pixels stay transparent.
struct Canvas {
    px: Vec<[u8; 4]>,
}

impl OriginDimensions for Canvas {
    fn size(&self) -> Size {
        Size::new(SIZE, SIZE)
    }
}

impl DrawTarget for Canvas {
    type Color = Rgb565;
    type Error = std::convert::Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(p, c) in pixels {
            if let (Ok(x), Ok(y)) = (u32::try_from(p.x), u32::try_from(p.y))
                && x < SIZE
                && y < SIZE
            {
                let i = usize::try_from(y * SIZE + x).unwrap_or(0);
                // 5/6/5-bit channels scaled to 8 bits.
                let r = u8::try_from(u16::from(c.r()) * 255 / 31).unwrap_or(255);
                let g = u8::try_from(u16::from(c.g()) * 255 / 63).unwrap_or(255);
                let b = u8::try_from(u16::from(c.b()) * 255 / 31).unwrap_or(255);
                self.px[i] = [r, g, b, 255];
            }
        }
        Ok(())
    }
}

/// The icon as PNG bytes.
#[must_use]
pub fn png() -> Vec<u8> {
    let mut c = Canvas {
        px: vec![[0; 4]; (SIZE * SIZE) as usize],
    };
    let tile = RoundedRectangle::with_equal_corners(
        Rectangle::new(Point::new(4, 4), Size::new(92, 92)),
        Size::new(18, 18),
    );
    let Ok(()) = tile
        .into_styled(PrimitiveStyle::with_fill(theme::header_bg()))
        .draw(&mut c);
    // Three status rows: dot and bar, like the HOME list.
    for (row, health, bar) in [
        (0, Health::Ok, 46),
        (1, Health::Warn, 34),
        (2, Health::Ok, 40),
    ] {
        let y = 24 + row * 22;
        let Ok(()) = Circle::new(Point::new(18, y), 14)
            .into_styled(PrimitiveStyle::with_fill(theme::health(health)))
            .draw(&mut c);
        let Ok(()) = RoundedRectangle::with_equal_corners(
            Rectangle::new(Point::new(40, y + 3), Size::new(bar, 8)),
            Size::new(4, 4),
        )
        .into_styled(PrimitiveStyle::with_fill(theme::muted()))
        .draw(&mut c);
    }
    encode(&c.px)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
    let mut body = kind.to_vec();
    body.extend_from_slice(data);
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32(&body).to_be_bytes());
}

/// PNG: 8-bit RGBA, filter 0 on every row, zlib with stored (uncompressed)
/// blocks. Small, dependency-free and byte-for-byte deterministic.
fn encode(px: &[[u8; 4]]) -> Vec<u8> {
    let mut raw = Vec::new();
    for row in px.chunks(SIZE as usize) {
        raw.push(0); // filter: none
        for p in row {
            raw.extend_from_slice(p);
        }
    }
    let mut z = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (i, block) in blocks.iter().enumerate() {
        z.push(u8::from(i + 1 == blocks.len()));
        let len = u16::try_from(block.len()).unwrap_or(u16::MAX);
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(block);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&SIZE.to_be_bytes());
    ihdr.extend_from_slice(&SIZE.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit, RGBA, deflate, adaptive, no interlace
    chunk(&mut out, *b"IHDR", &ihdr);
    chunk(&mut out, *b"IDAT", &z);
    chunk(&mut out, *b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_match_known_values() {
        assert_eq!(crc32(b"IEND"), 0xAE42_6082);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn the_committed_icon_is_regenerated_exactly() {
        let committed = include_bytes!("../../../packaging/pocketops.png");
        assert!(
            png() == committed,
            "packaging/pocketops.png is stale: cargo run -p pocketops-fb --example icon -- packaging/pocketops.png"
        );
    }

    #[test]
    fn header_says_100x100_rgba_and_corners_are_transparent() {
        let p = png();
        assert_eq!(&p[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&p[16..26], &[0, 0, 0, 100, 0, 0, 0, 100, 8, 6]);
        // Pixel (0,0) is outside the rounded tile: alpha 0. Its RGBA bytes
        // sit right after the first row's filter byte in the raw data,
        // which starts 2 bytes into IDAT's zlib stream + 5 bytes of the
        // stored-block header.
        let idat = p.windows(4).position(|w| w == b"IDAT").unwrap() + 4;
        assert_eq!(p[idat + 2 + 5], 0, "row filter");
        assert_eq!(&p[idat + 2 + 5 + 1..idat + 2 + 5 + 5], &[0, 0, 0, 0]);
    }
}
