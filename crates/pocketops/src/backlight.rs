//! The screen's backlight: off when idle, back on with a key, and always
//! restored when pocketops exits so the launcher never comes back dark.
//!
//! On the CardputerZero it is `/sys/class/backlight/backlight/brightness`
//! (`root:video 0664`, max 100); pocketops runs in `video`, and its sandbox
//! (`ProtectSystem=strict`) leaves `/sys` writable.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use pocketops_core::idle::MAX_LAUNCHER_FILE;

/// The device's backlight directory.
pub const DEVICE_BACKLIGHT: &str = "/sys/class/backlight/backlight";

/// Something that can turn the screen on and off.
pub trait Backlight {
    /// Turn the backlight on (the level found at start) or off.
    fn set(&self, on: bool);
    /// Put the backlight back as it was at start (on every exit).
    fn restore(&self) {
        self.set(true);
    }
}

/// No backlight (development machines, tests): does nothing.
pub struct NoBacklight;

impl Backlight for NoBacklight {
    fn set(&self, _on: bool) {}
}

/// The backlight and when to turn it off (`None` = never): what the main
/// loop needs to save power.
#[derive(Clone, Copy)]
pub struct ScreenPower<'a> {
    /// The backlight.
    pub backlight: &'a dyn Backlight,
    /// The device's screen timeout.
    pub off_after: Option<std::time::Duration>,
}

impl ScreenPower<'_> {
    /// No backlight, never off (tests, development machines).
    pub const NONE: ScreenPower<'static> = ScreenPower {
        backlight: &NoBacklight,
        off_after: None,
    };
}

/// A sysfs backlight.
pub struct Sysfs {
    file: PathBuf,
    on_level: u32,
    warned: AtomicBool,
}

fn read_number(p: &Path) -> Option<u32> {
    std::fs::read_to_string(p).ok()?.trim().parse().ok()
}

impl Sysfs {
    /// The backlight in `dir`, its "on" level taken from the current
    /// brightness (`max_brightness` if it reads 0). `None` if `dir` isn't a
    /// readable backlight.
    #[must_use]
    pub fn open(dir: &Path) -> Option<Self> {
        let max = read_number(&dir.join("max_brightness")).filter(|m| *m > 0)?;
        let now = read_number(&dir.join("brightness"))?;
        Some(Self {
            file: dir.join("brightness"),
            on_level: if now == 0 { max } else { now.min(max) },
            warned: AtomicBool::new(false),
        })
    }
}

impl Backlight for Sysfs {
    fn set(&self, on: bool) {
        let level = if on { self.on_level } else { 0 };
        if let Err(e) = std::fs::write(&self.file, level.to_string())
            && !self.warned.swap(true, Ordering::Relaxed)
        {
            // Once: the screen just stays on; pocketops carries on.
            eprintln!("pocketops: can't set the backlight: {e}");
        }
    }
}

/// The M5 launcher's settings file under `home`, if it exists, is readable
/// and no larger than [`MAX_LAUNCHER_FILE`].
#[must_use]
pub fn read_launcher_setting(home: &Path) -> Option<Vec<u8>> {
    let path = home.join(".config/cardputerzero/config.json");
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_LAUNCHER_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= MAX_LAUNCHER_FILE).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("pocketops-backlight-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sysfs_keeps_the_start_level_and_writes_off_and_on() {
        let d = dir("level");
        std::fs::write(d.join("max_brightness"), "100\n").unwrap();
        std::fs::write(d.join("brightness"), "60\n").unwrap();
        let b = Sysfs::open(&d).unwrap();
        b.set(false);
        assert_eq!(std::fs::read_to_string(d.join("brightness")).unwrap(), "0");
        b.set(true);
        assert_eq!(std::fs::read_to_string(d.join("brightness")).unwrap(), "60");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_dark_start_comes_back_at_max() {
        let d = dir("dark");
        std::fs::write(d.join("max_brightness"), "100\n").unwrap();
        std::fs::write(d.join("brightness"), "0\n").unwrap();
        let b = Sysfs::open(&d).unwrap();
        b.restore();
        assert_eq!(
            std::fs::read_to_string(d.join("brightness")).unwrap(),
            "100"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_backlight_dir_is_none_and_a_failed_write_is_harmless() {
        assert!(Sysfs::open(Path::new("/nonexistent/backlight")).is_none());
        let b = Sysfs {
            file: PathBuf::from("/nonexistent/backlight/brightness"),
            on_level: 100,
            warned: AtomicBool::new(false),
        };
        b.set(false);
        b.set(true);
        assert!(b.warned.load(Ordering::Relaxed));
    }

    #[test]
    fn launcher_file_read_and_too_big_ignored() {
        let home = dir("home");
        assert!(read_launcher_setting(&home).is_none());
        std::fs::create_dir_all(home.join(".config/cardputerzero")).unwrap();
        let f = home.join(".config/cardputerzero/config.json");
        std::fs::write(&f, br#"{"dark_time":300}"#).unwrap();
        assert_eq!(
            read_launcher_setting(&home).as_deref(),
            Some(&br#"{"dark_time":300}"#[..])
        );
        std::fs::write(&f, vec![b' '; MAX_LAUNCHER_FILE + 1]).unwrap();
        assert!(read_launcher_setting(&home).is_none());
        let _ = std::fs::remove_dir_all(&home);
    }
}
