//! Layout helpers shared by the screens: which rows of a scrolling list are
//! on screen ([`window`]) and a compact age ([`fmt_age`]). The drawing
//! pieces live in [`crate::ui`] since U1/U4/U6.

use std::time::Duration;

/// Which rows of a scrolling list are on screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// First item shown.
    pub start: usize,
    /// One past the last item shown.
    pub end: usize,
    /// Total items.
    pub len: usize,
}

impl Window {
    /// Items hidden above.
    #[must_use]
    pub fn above(&self) -> usize {
        self.start
    }

    /// Items hidden below.
    #[must_use]
    pub fn below(&self) -> usize {
        self.len - self.end
    }
}

/// Fit `len` items into `slots` rows keeping item `focus` visible. When
/// items are hidden, one slot above and/or below is used for a "N more" line,
/// so nothing (in particular a problem) disappears without a trace.
#[must_use]
pub fn window(len: usize, slots: usize, focus: usize) -> Window {
    if len <= slots {
        return Window {
            start: 0,
            end: len,
            len,
        };
    }
    if slots < 3 {
        // Too small for indicators on both sides; show what fits.
        let start = focus
            .min(len - 1)
            .saturating_sub(slots.saturating_sub(1) / 2);
        let start = start.min(len.saturating_sub(slots.max(1)));
        return Window {
            start,
            end: (start + slots.max(1)).min(len),
            len,
        };
    }
    let focus = focus.min(len - 1);
    // Top of the list: only a "below" line.
    if focus < slots - 1 {
        return Window {
            start: 0,
            end: slots - 1,
            len,
        };
    }
    // Bottom of the list: only an "above" line.
    if focus >= len - (slots - 1) {
        return Window {
            start: len - (slots - 1),
            end: len,
            len,
        };
    }
    // Middle: lines above and below, focus centred.
    let cap = slots - 2;
    let start = (focus + 1)
        .saturating_sub(cap.div_ceil(2))
        .clamp(1, len - 1 - cap);
    Window {
        start,
        end: start + cap,
        len,
    }
}

/// Compact age for tight layouts: `45s`, `12m`, `3h`, `2d`.
#[must_use]
pub fn fmt_age(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s}s"),
        60..3_600 => format!("{}m", s / 60),
        3_600..86_400 => format!("{}h", s / 3_600),
        _ => format!("{}d", s / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_keeps_focus_visible_and_reserves_indicator_rows() {
        assert_eq!(
            window(3, 7, 2),
            Window {
                start: 0,
                end: 3,
                len: 3
            }
        );
        assert_eq!(
            window(20, 7, 0),
            Window {
                start: 0,
                end: 6,
                len: 20
            }
        );
        assert_eq!(
            window(20, 7, 19),
            Window {
                start: 14,
                end: 20,
                len: 20
            }
        );
        let mid = window(20, 7, 10);
        assert_eq!(
            (mid.end - mid.start, mid.above() > 0, mid.below() > 0),
            (5, true, true)
        );
        assert!((mid.start..mid.end).contains(&10));
    }

    mod fuzz {
        //! Any length and focus must fit its slots and never panic.
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn window_always_fits_and_shows_the_focus(len in 0usize..200, slots in 1usize..10, focus in 0usize..250) {
                let w = window(len, slots, focus);
                prop_assert!(w.start <= w.end && w.end <= len);
                let lines = (w.end - w.start) + usize::from(w.above() > 0 && slots >= 3)
                    + usize::from(w.below() > 0 && slots >= 3);
                prop_assert!(lines <= slots, "{w:?} uses {lines} of {slots}");
                if len > 0 {
                    prop_assert!((w.start..w.end).contains(&focus.min(len - 1)));
                }
            }

            #[test]
            fn fmt_age_never_panics(secs in any::<u64>()) {
                let _ = fmt_age(Duration::from_secs(secs));
            }
        }
    }

    #[test]
    fn fmt_age_picks_the_largest_whole_unit() {
        assert_eq!(fmt_age(Duration::from_secs(45)), "45s");
        assert_eq!(fmt_age(Duration::from_secs(12 * 60 + 59)), "12m");
        assert_eq!(fmt_age(Duration::from_hours(3)), "3h");
        assert_eq!(fmt_age(Duration::from_secs(2 * 86_400 + 5)), "2d");
    }
}
