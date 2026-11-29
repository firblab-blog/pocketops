//! CardputerZero frontend for pocketops.
//!
//! Every screen is a function that draws a [`pocketops_core::model::Snapshot`]
//! onto any `embedded-graphics` [`DrawTarget`] with `Rgb565` colour, the
//! CardputerZero's native framebuffer format. The same drawing code renders
//! to the device framebuffer, to PNG previews and to snapshot tests.
//!
//! [`DrawTarget`]: embedded_graphics::draw_target::DrawTarget

pub mod assets;
#[cfg(unix)]
pub mod device;
pub mod frame;
pub mod icon;
#[cfg(unix)]
pub mod input;
pub mod sample;
pub mod screens;
pub mod theme;
pub mod ui;
pub mod widgets;

/// Display width in pixels (ST7789V, landscape).
pub const WIDTH: u32 = 320;
/// Display height in pixels.
pub const HEIGHT: u32 = 170;
