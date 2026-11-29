//! Data-source adapters. Each turns one service's API into validated model
//! data and an [`crate::model::AreaStatus`] for the HOME screen, using only
//! [`crate::net::Client`].

pub mod alertmanager;
pub mod prometheus;
pub mod proxmox;
pub mod uptime_kuma;

/// Longest name kept from any server (node, guest, monitor, …).
pub(crate) const MAX_NAME: usize = 64;

/// Strip control characters, trim and cap length: names from servers reach
/// the screen, so they must not carry terminal escapes or overflow layouts.
/// Empty after cleaning is `None`.
pub(crate) fn clean_name(s: Option<&str>) -> Option<String> {
    clean_capped(s, MAX_NAME)
}

/// [`clean_name`] with its own length cap, for other server-supplied text
/// shown on screen (a monitor's type or target).
pub(crate) fn clean_capped(s: Option<&str>, max: usize) -> Option<String> {
    let cleaned: String = s?.chars().filter(|c| !c.is_control()).take(max).collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Seconds since the Unix epoch for an RFC 3339 timestamp as Alertmanager
/// writes it (`2026-11-17T01:36:34.337Z`, or with a `±hh:mm` offset).
/// Fractional seconds are dropped. `None` for anything malformed or out of
/// range (years 1970-9999), so a bad timestamp never becomes a bogus age.
#[must_use]
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't')
    {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = s.get(r)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, min, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 9 {
            return None;
        }
        rest = &frac[digits..];
    }
    let offset = match rest.as_bytes() {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let digits = [*h1, *h2, *m1, *m2];
            if !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let off_h = i64::from(h1 - b'0') * 10 + i64::from(h2 - b'0');
            let off_m = i64::from(m1 - b'0') * 10 + i64::from(m2 - b'0');
            if off_h > 23 || off_m > 59 {
                return None;
            }
            let secs = off_h * 3600 + off_m * 60;
            if *sign == b'+' { secs } else { -secs }
        }
        _ => return None,
    };
    // Days from civil (Howard Hinnant's algorithm), proleptic Gregorian.
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let yoe = shifted - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + min * 60 + sec - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2000-03-01T00:00:00Z"), Some(951_868_800));
        // From the Alertmanager fixture.
        assert_eq!(
            parse_rfc3339("2026-11-17T01:36:34.337Z"),
            Some(1_794_879_394)
        );
        assert_eq!(
            parse_rfc3339("2026-11-17T03:36:34+02:00"),
            Some(1_794_879_394)
        );
        assert_eq!(
            parse_rfc3339("2026-11-16T20:36:34.5-05:00"),
            Some(1_794_879_394)
        );
    }

    #[test]
    fn rfc3339_rejects_malformed_input() {
        for bad in [
            "",
            "2026-11-17",
            "2026-11-17 01:36:34Z",
            "2026-13-17T01:36:34Z",
            "2026-11-17T24:00:00Z",
            "2026-11-17T01:36:34",
            "2026-11-17T01:36:34.Z",
            "2026-11-17T01:36:34+0200",
            "0001-01-01T00:00:00Z",
            "+026-11-17T01:36:34Z",
            "2026-11-17T01:36:34Zjunk",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad:?}");
        }
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn rfc3339_never_panics(s in "\\PC{0,40}") {
                let _ = parse_rfc3339(&s);
            }
        }
    }
}
