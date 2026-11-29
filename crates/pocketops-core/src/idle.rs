//! The device's screen timeout, read from the M5 launcher's settings
//! (`~/.config/cardputerzero/config.json`, key `dark_time`, seconds), so
//! pocketops turns the screen off when the launcher would. The file is not
//! ours: it is parsed defensively and only `dark_time` is read.

use std::time::Duration;

/// The launcher's own default when `dark_time` was never set.
pub const DEFAULT_SCREEN_OFF: Duration = Duration::from_secs(30);
/// Larger launcher files are not read (the real one is about 1 KiB).
pub const MAX_LAUNCHER_FILE: usize = 64 * 1024;
const MIN_SECS: i64 = 5;
const MAX_SECS: i64 = 86_400;

/// When to turn the screen off, from the launcher file's bytes (`None` if
/// it couldn't be read). `None` back means never. A missing, oversized or
/// malformed file, or a `dark_time` that isn't an integer, gives the
/// launcher's default; `0` or less means never; anything else is clamped
/// to 5 s - 24 h.
#[must_use]
pub fn screen_off_after(bytes: Option<&[u8]>) -> Option<Duration> {
    let Some(bytes) = bytes.filter(|b| b.len() <= MAX_LAUNCHER_FILE) else {
        return Some(DEFAULT_SCREEN_OFF);
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Some(DEFAULT_SCREEN_OFF);
    };
    match value.get("dark_time").and_then(serde_json::Value::as_i64) {
        None => Some(DEFAULT_SCREEN_OFF),
        Some(s) if s <= 0 => None,
        Some(s) => Some(Duration::from_secs(
            s.clamp(MIN_SECS, MAX_SECS).unsigned_abs(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S30: Option<Duration> = Some(Duration::from_secs(30));

    #[test]
    fn missing_file_or_key_is_30_s() {
        assert_eq!(screen_off_after(None), S30);
        assert_eq!(screen_off_after(Some(b"{}")), S30);
        assert_eq!(screen_off_after(Some(b"not json")), S30);
        assert_eq!(screen_off_after(Some(br#"{"dark_time":"x"}"#)), S30);
        assert_eq!(screen_off_after(Some(br#"{"dark_time":2.5}"#)), S30);
        let mut big = br#"{"dark_time":300,"pad":""#.to_vec();
        big.resize(MAX_LAUNCHER_FILE + 1, b' ');
        assert_eq!(screen_off_after(Some(&big)), S30);
    }

    #[test]
    fn dark_time_in_seconds() {
        let real = br#"{"app_Python":1,"appstore":{"registry":{"count":1}},"dark_time":300}"#;
        assert_eq!(screen_off_after(Some(real)), Some(Duration::from_secs(300)));
        assert_eq!(screen_off_after(Some(br#"{"dark_time":30}"#)), S30);
    }

    #[test]
    fn zero_or_negative_is_never() {
        assert_eq!(screen_off_after(Some(br#"{"dark_time":0}"#)), None);
        assert_eq!(screen_off_after(Some(br#"{"dark_time":-5}"#)), None);
    }

    #[test]
    fn clamped() {
        assert_eq!(
            screen_off_after(Some(br#"{"dark_time":1}"#)),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            screen_off_after(Some(br#"{"dark_time":999999}"#)),
            Some(Duration::from_hours(24))
        );
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_bytes_never_panic(b in prop::collection::vec(any::<u8>(), 0..256)) {
                let _ = screen_off_after(Some(&b));
            }
        }
    }
}
