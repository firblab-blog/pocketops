//! The CardputerZero's screen and keyboard (`docs/device-cardputer-zero.md`).
//!
//! - [`Framebuffer`]: writes whole [`Frame`]s to `/dev/fb_lcd`, after checking
//!   in sysfs that it really is the 320×170 RGB565 panel, so pocketops can
//!   never draw garbage onto some other display.
//! - [`Keyboard`] (Linux): reads key events from the built-in keyboard while
//!   holding an **exclusive grab**. Without it every key, the unlock
//!   passphrase included, would also reach the vendor launcher and the
//!   kernel's console and `SysRq` handlers. If the grab fails, opening fails:
//!   pocketops never reads the keyboard ungrabbed.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use crate::frame::{BYTES, Frame, STRIDE};
use crate::{HEIGHT, WIDTH};

/// The panel's framebuffer (a stable alias for `fb0`).
pub const FRAMEBUFFER: &str = "/dev/fb_lcd";
/// The built-in keyboard's event device.
pub const KEYBOARD: &str = "/dev/input/by-path/platform-3f804000.i2c-event";

/// Why a device can't be used. Never contains data read from a device.
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// The device or its sysfs entry can't be opened or read.
    #[error("cannot use {path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The framebuffer isn't the 320×170 RGB565 panel.
    #[error("{path} is {found}, expected 320x170 at 16 bits per pixel, stride 640")]
    WrongGeometry {
        /// The framebuffer.
        path: PathBuf,
        /// What sysfs reported.
        found: String,
    },
    /// The keyboard couldn't be grabbed exclusively (another program holds
    /// a grab); pocketops refuses to read it ungrabbed.
    #[error("cannot grab the keyboard {path} exclusively: {source}")]
    NoGrab {
        /// The keyboard.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> DeviceError + '_ {
    move |source| DeviceError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The panel's framebuffer, open for writing.
#[derive(Debug)]
pub struct Framebuffer {
    file: File,
}

impl Framebuffer {
    /// Open `path` (normally [`FRAMEBUFFER`]) after checking its geometry
    /// in `/sys/class/graphics/<fbN>/`.
    ///
    /// # Errors
    /// [`DeviceError::Io`] or [`DeviceError::WrongGeometry`].
    pub fn open(path: &Path) -> Result<Self, DeviceError> {
        let real = std::fs::canonicalize(path).map_err(io_err(path))?;
        let name = real.file_name().map(PathBuf::from).unwrap_or_default();
        Self::open_with(path, &Path::new("/sys/class/graphics").join(name))
    }

    /// [`Framebuffer::open`] with the sysfs directory given (for tests).
    ///
    /// # Errors
    /// As [`Framebuffer::open`].
    pub fn open_with(path: &Path, sysfs: &Path) -> Result<Self, DeviceError> {
        let read = |attr: &str| {
            let p = sysfs.join(attr);
            std::fs::read_to_string(&p)
                .map(|s| s.trim().to_owned())
                .map_err(|source| DeviceError::Io { path: p, source })
        };
        let (size, bpp, stride) = (
            read("virtual_size")?,
            read("bits_per_pixel")?,
            read("stride")?,
        );
        if size != format!("{WIDTH},{HEIGHT}") || bpp != "16" || stride != STRIDE.to_string() {
            return Err(DeviceError::WrongGeometry {
                path: path.to_path_buf(),
                found: format!("{size} at {bpp} bits per pixel, stride {stride}"),
            });
        }
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(io_err(path))?;
        Ok(Self { file })
    }

    /// Show `frame`: one write of the whole frame at offset 0.
    ///
    /// # Errors
    /// The write's I/O error.
    pub fn show(&self, frame: &Frame) -> std::io::Result<()> {
        debug_assert_eq!(frame.as_bytes().len(), BYTES);
        self.file.write_all_at(frame.as_bytes(), 0)
    }
}

/// The built-in keyboard, grabbed exclusively for as long as this lives
/// (the kernel also drops the grab if the process exits or crashes).
#[cfg(target_os = "linux")]
pub struct Keyboard {
    dev: evdev::raw_stream::RawDevice,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for Keyboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyboard").finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl Keyboard {
    /// Open and grab `path` (normally [`KEYBOARD`]).
    ///
    /// # Errors
    /// [`DeviceError::Io`], or [`DeviceError::NoGrab`] if the exclusive grab
    /// fails; the device is then closed again, never read ungrabbed.
    pub fn open(path: &Path) -> Result<Self, DeviceError> {
        let mut dev = evdev::raw_stream::RawDevice::open(path).map_err(io_err(path))?;
        dev.grab().map_err(|source| DeviceError::NoGrab {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(Self { dev })
    }

    /// Wait for key events and return them as `(code, value)` pairs (value
    /// 1 press, 2 repeat, 0 release), for [`crate::input::Translator`].
    ///
    /// # Errors
    /// The read's I/O error (for example the device went away).
    pub fn read(&mut self) -> std::io::Result<Vec<(u16, i32)>> {
        Ok(self
            .dev
            .fetch_events()?
            .filter(|e| e.event_type() == evdev::EventType::KEY)
            .map(|e| (e.code(), e.value()))
            .collect())
    }
}

#[cfg(target_os = "linux")]
impl Drop for Keyboard {
    fn drop(&mut self) {
        let _ = self.dev.ungrab();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake(name: &str, size: &str, bpp: &str, stride: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("pocketops-fb-{name}-{}", std::process::id()));
        let sys = dir.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        std::fs::write(sys.join("virtual_size"), format!("{size}\n")).unwrap();
        std::fs::write(sys.join("bits_per_pixel"), format!("{bpp}\n")).unwrap();
        std::fs::write(sys.join("stride"), format!("{stride}\n")).unwrap();
        let dev = dir.join("fb");
        std::fs::write(&dev, vec![0u8; BYTES]).unwrap();
        (dev, sys)
    }

    #[test]
    fn writes_a_whole_frame_to_the_right_panel() {
        let (dev, sys) = fake("ok", "320,170", "16", "640");
        let fb = Framebuffer::open_with(&dev, &sys).unwrap();
        let mut frame = Frame::new();
        embedded_graphics::prelude::DrawTarget::clear(
            &mut frame,
            embedded_graphics::pixelcolor::Rgb565::new(31, 0, 0),
        )
        .unwrap();
        fb.show(&frame).unwrap();
        let written = std::fs::read(&dev).unwrap();
        assert_eq!(written.len(), BYTES);
        assert_eq!(&written[..2], &[0x00, 0xF8]);
        let _ = std::fs::remove_dir_all(dev.parent().unwrap());
    }

    #[test]
    fn refuses_any_other_display() {
        for (name, size, bpp, stride) in [
            ("hdmi", "1920,1080", "32", "7680"),
            ("rotated", "170,320", "16", "340"),
            ("bpp", "320,170", "32", "1280"),
            ("pad", "320,170", "16", "704"),
        ] {
            let (dev, sys) = fake(name, size, bpp, stride);
            let err = Framebuffer::open_with(&dev, &sys).unwrap_err();
            assert!(
                matches!(err, DeviceError::WrongGeometry { .. }),
                "{name}: {err}"
            );
            let _ = std::fs::remove_dir_all(dev.parent().unwrap());
        }
        let missing =
            Framebuffer::open_with(Path::new("/nonexistent/fb"), Path::new("/nonexistent"));
        assert!(matches!(missing, Err(DeviceError::Io { .. })));
    }
}
