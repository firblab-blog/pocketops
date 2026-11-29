//! Keyboard input: Linux key codes from the CardputerZero's keyboard turned
//! into [`Key`]s.
//!
//! The keyboard's kernel driver already applies the Fn and Sym layers (see
//! `docs/device-cardputer-zero.md`), so a code here is final, except that
//! the **Sym layer emits repurposed codes** for its symbols: Sym+1 sends
//! `KEY_LEFTBRACE` (26), which means `!` on this keyboard, not `[`. Those 32
//! codes are translated with [`SYM`], `M5Stack`'s table; everything else
//! follows the US layout, as the device's own console does.
//!
//! Alt has no meaning in pocketops yet: an Alt+key combination is dropped
//! rather than sent as the plain key.

use pocketops_core::console::keys::Key;

/// The Sym layer's symbols, by the key code the driver emits. From `M5Stack`'s
/// `tca8418_keypad_m5stack_keymap.map` (m5stack-linux-dtoverlays
/// `modules/tca8418-1.0`, commit `00075ea5`; SHA-256 `ac70eb97…`, the same
/// file as on the surveyed device).
pub const SYM: [(u16, char); 32] = [
    (26, '!'),
    (27, '@'),
    (39, '#'),
    (40, '$'),
    (41, '%'),
    (43, '^'),
    (51, '&'),
    (52, '*'),
    (53, '('),
    (94, ')'),
    (55, '~'),
    (69, '`'),
    (70, '_'),
    (71, '-'),
    (72, '+'),
    (73, '='),
    (74, '['),
    (75, ']'),
    (76, '{'),
    (77, '}'),
    (79, ';'),
    (80, ':'),
    (81, '\''),
    (82, '"'),
    (83, '<'),
    (85, '>'),
    (86, '\\'),
    (89, '|'),
    (90, ','),
    (91, '.'),
    (92, '/'),
    (93, '?'),
];

const SHIFT: [u16; 2] = [42, 54];
const CTRL: [u16; 2] = [29, 97];
const ALT: [u16; 2] = [56, 100];

/// The character a base-layer key types, with and without Shift.
fn base(code: u16) -> Option<(char, char)> {
    const ROWS: [(u16, &str, &str); 4] = [
        (16, "qwertyuiop", "QWERTYUIOP"),
        (30, "asdfghjkl", "ASDFGHJKL"),
        (44, "zxcvbnm", "ZXCVBNM"),
        (2, "1234567890", "!@#$%^&*()"),
    ];
    if code == 57 {
        return Some((' ', ' '));
    }
    ROWS.iter().find_map(|(first, plain, shifted)| {
        let i = usize::from(code.checked_sub(*first)?);
        Some((plain.chars().nth(i)?, shifted.chars().nth(i)?))
    })
}

fn special(code: u16) -> Option<Key> {
    Some(match code {
        1 => Key::Escape,
        14 => Key::Backspace,
        15 => Key::Tab,
        28 => Key::Enter,
        102 => Key::Home,
        103 => Key::Up,
        104 => Key::PageUp,
        105 => Key::Left,
        106 => Key::Right,
        107 => Key::End,
        108 => Key::Down,
        109 => Key::PageDown,
        111 => Key::Delete,
        _ => return None,
    })
}

/// Turns key events into [`Key`]s, tracking Shift, Ctrl and Alt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Translator {
    shift: bool,
    ctrl: bool,
    alt: bool,
}

impl Translator {
    /// Handle one key event: `code` is the Linux key code, `value` is 1 for
    /// press, 2 for auto-repeat and 0 for release. Returns the key typed,
    /// if any. Codes with no meaning here (the driver's layer status codes,
    /// media and brightness keys, F-keys, `SysRq`) return `None`.
    pub fn on(&mut self, code: u16, value: i32) -> Option<Key> {
        let pressed = value != 0;
        for (codes, flag) in [
            (SHIFT, &mut self.shift),
            (CTRL, &mut self.ctrl),
            (ALT, &mut self.alt),
        ] {
            if codes.contains(&code) {
                *flag = pressed;
                return None;
            }
        }
        if !pressed || self.alt {
            return None;
        }
        if let Some(k) = special(code) {
            return Some(k);
        }
        let ch = SYM
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, ch)| *ch)
            .or_else(|| {
                base(code).map(|(plain, shifted)| if self.shift { shifted } else { plain })
            })?;
        Some(if self.ctrl {
            Key::Ctrl(ch.to_ascii_lowercase())
        } else {
            Key::Char(ch)
        })
    }

    /// Forget held modifiers (after the keyboard was reopened).
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(events: &[(u16, i32)]) -> Vec<Key> {
        let mut t = Translator::default();
        events.iter().filter_map(|(c, v)| t.on(*c, *v)).collect()
    }

    #[test]
    fn letters_digits_and_shift() {
        assert_eq!(
            typed(&[
                (30, 1),
                (30, 0),
                (44, 1),
                (44, 0),
                (2, 1),
                (2, 0),
                (11, 1),
                (57, 1)
            ]),
            [
                Key::Char('a'),
                Key::Char('z'),
                Key::Char('1'),
                Key::Char('0'),
                Key::Char(' ')
            ]
        );
        // Shift as the driver reports a one-shot tap: down, key, up.
        assert_eq!(
            typed(&[(42, 1), (30, 1), (30, 0), (42, 0), (30, 1)]),
            [Key::Char('A'), Key::Char('a')]
        );
        assert_eq!(typed(&[(42, 1), (2, 1)]), [Key::Char('!')]);
    }

    #[test]
    fn sym_layer_codes_mean_the_printed_symbol() {
        // Sym status code 383 is ignored; 26 is `!`, not `[`.
        assert_eq!(
            typed(&[(383, 1), (26, 1), (26, 0), (383, 0)]),
            [Key::Char('!')]
        );
        assert_eq!(typed(&[(92, 1)]), [Key::Char('/')]);
        assert_eq!(typed(&[(69, 1)]), [Key::Char('`')]);
        let codes: std::collections::BTreeSet<u16> = SYM.iter().map(|(c, _)| *c).collect();
        assert_eq!(codes.len(), 32, "no duplicate codes");
        assert!(
            SYM.iter()
                .all(|(c, _)| base(*c).is_none() && special(*c).is_none()),
            "Sym codes never collide with base-layer keys"
        );
    }

    #[test]
    fn fn_layer_navigation_and_specials() {
        // Fn status 389 ignored; Fn+F/Z/X/C arrive as arrows.
        assert_eq!(
            typed(&[(389, 1), (103, 1), (105, 1), (108, 1), (106, 1), (389, 0)]),
            [Key::Up, Key::Left, Key::Down, Key::Right]
        );
        assert_eq!(
            typed(&[
                (28, 1),
                (14, 1),
                (15, 1),
                (1, 1),
                (111, 1),
                (102, 1),
                (107, 1),
                (104, 1),
                (109, 1)
            ]),
            [
                Key::Enter,
                Key::Backspace,
                Key::Tab,
                Key::Escape,
                Key::Delete,
                Key::Home,
                Key::End,
                Key::PageUp,
                Key::PageDown
            ]
        );
        // SysRq (Fn+J), media, F1 and brightness mean nothing here.
        assert_eq!(typed(&[(99, 1), (164, 1), (59, 1), (224, 1), (0, 1)]), []);
    }

    #[test]
    fn ctrl_and_alt() {
        assert_eq!(typed(&[(29, 1), (46, 1)]), [Key::Ctrl('c')]);
        assert_eq!(typed(&[(29, 1), (42, 1), (20, 1)]), [Key::Ctrl('t')]);
        assert_eq!(
            typed(&[(56, 1), (46, 1), (56, 0), (46, 1)]),
            [Key::Char('c')],
            "Alt+C dropped"
        );
        // Releases and repeats.
        assert_eq!(typed(&[(30, 0)]), []);
        assert_eq!(typed(&[(30, 2)]), [Key::Char('a')]);
    }
}
