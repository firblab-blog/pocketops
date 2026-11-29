//! An in-memory 320×170 RGB565 frame: screens draw into it, then the device
//! backend writes its bytes to the framebuffer in one go (no tearing from
//! drawing straight to the device, and the same pixels the snapshot tests
//! check).
//!
//! Byte layout matches the CardputerZero's `/dev/fb0` (see
//! `docs/device-cardputer-zero.md`): 16 bits per pixel, little-endian
//! RGB565, rows of 640 bytes with no padding.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::pixelcolor::raw::RawU16;
use embedded_graphics::prelude::*;

use crate::{HEIGHT, WIDTH};

/// Bytes per row.
pub const STRIDE: usize = WIDTH as usize * 2;
/// Bytes per frame.
pub const BYTES: usize = STRIDE * HEIGHT as usize;

/// One frame.
#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    bytes: Vec<u8>,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame").finish_non_exhaustive()
    }
}

impl Default for Frame {
    fn default() -> Self {
        Self::new()
    }
}

impl Frame {
    /// A black frame.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: vec![0; BYTES],
        }
    }

    /// The bytes to write to the framebuffer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The pixel at `p`, if on screen.
    #[must_use]
    pub fn pixel(&self, p: Point) -> Option<Rgb565> {
        let i = Self::offset(p)?;
        let raw = u16::from_le_bytes([self.bytes[i], self.bytes[i + 1]]);
        Some(Rgb565::from(RawU16::new(raw)))
    }

    fn offset(p: Point) -> Option<usize> {
        let x = usize::try_from(p.x).ok()?;
        let y = usize::try_from(p.y).ok()?;
        (x < WIDTH as usize && y < HEIGHT as usize).then_some(y * STRIDE + x * 2)
    }
}

impl OriginDimensions for Frame {
    fn size(&self) -> Size {
        Size::new(WIDTH, HEIGHT)
    }
}

impl DrawTarget for Frame {
    type Color = Rgb565;
    type Error = std::convert::Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(p, c) in pixels {
            // Off-screen pixels are dropped (the bounds tests make sure
            // screens never draw any).
            if let Some(i) = Self::offset(p) {
                let raw: u16 = RawU16::from(c).into_inner();
                self.bytes[i..i + 2].copy_from_slice(&raw.to_le_bytes());
            }
        }
        Ok(())
    }

    fn clear(&mut self, color: Self::Color) -> Result<(), Self::Error> {
        let le = RawU16::from(color).into_inner().to_le_bytes();
        for px in self.bytes.as_chunks_mut::<2>().0 {
            *px = le;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_little_endian_rgb565_without_padding() {
        let mut f = Frame::new();
        assert_eq!(f.as_bytes().len(), 320 * 170 * 2);
        // Pure red is 0xF800 in RGB565: little-endian bytes 00 F8.
        Pixel(Point::new(1, 0), Rgb565::RED).draw(&mut f).unwrap();
        assert_eq!(&f.as_bytes()[2..4], &[0x00, 0xF8]);
        // Row 1 starts 640 bytes in.
        Pixel(Point::new(0, 1), Rgb565::BLUE).draw(&mut f).unwrap();
        assert_eq!(&f.as_bytes()[640..642], &[0x1F, 0x00]);
        assert_eq!(f.pixel(Point::new(1, 0)), Some(Rgb565::RED));
        assert_eq!(f.pixel(Point::new(320, 0)), None);
    }

    #[test]
    fn off_screen_is_dropped_and_clear_fills() {
        let mut f = Frame::new();
        Pixel(Point::new(-1, 5), Rgb565::WHITE)
            .draw(&mut f)
            .unwrap();
        Pixel(Point::new(5, 170), Rgb565::WHITE)
            .draw(&mut f)
            .unwrap();
        assert!(f.as_bytes().iter().all(|b| *b == 0));
        f.clear(Rgb565::GREEN).unwrap();
        assert_eq!(f.pixel(Point::new(319, 169)), Some(Rgb565::GREEN));
    }
}
