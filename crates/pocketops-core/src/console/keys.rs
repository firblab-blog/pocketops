//! Keys typed on the console: everything goes to the device, except after
//! the Ctrl-T prefix (tio's convention), which reaches pocketops instead.
//!
//! | After Ctrl-T | Does |
//! |---|---|
//! | `q` | leave the console screen |
//! | `1`-`9` | switch to that screen |
//! | `l` | lock pocketops (wipes the console) |
//! | `b` | ask to send BREAK; `y` confirms, anything else cancels |
//! | `z` | toggle the screen between the readable window and all 80×24 |
//! | Page Up / Page Down | scroll back / forward one page |
//! | Ctrl-T | send a literal Ctrl-T |
//! | anything else | cancel; nothing is sent |

/// A key as the input layer reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// A printable character.
    Char(char),
    /// A letter (or `@[\]^_`) with Ctrl held.
    Ctrl(char),
    /// Enter.
    Enter,
    /// Backspace.
    Backspace,
    /// Tab.
    Tab,
    /// Escape.
    Escape,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
    /// Arrow left.
    Left,
    /// Arrow right.
    Right,
    /// Home.
    Home,
    /// End.
    End,
    /// Delete (forward).
    Delete,
    /// Page up.
    PageUp,
    /// Page down.
    PageDown,
}

impl Key {
    /// The CardputerZero has no arrow keys: they are Fn+F (up), Fn+Z (left),
    /// Fn+X (down) and Fn+C (right), and Fn is sticky, so every move is two
    /// presses. Screens that only move and choose take the plain letters
    /// as the arrows too. Text fields and an open console don't use this:
    /// there, the letters are typed.
    #[must_use]
    pub fn plain_arrows(self) -> Self {
        match self {
            Self::Char('f') => Self::Up,
            Self::Char('z') => Self::Left,
            Self::Char('x') => Self::Down,
            Self::Char('c') => Self::Right,
            other => other,
        }
    }
}

/// What a key does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send these bytes to the device.
    Send(Vec<u8>),
    /// The prefix was pressed; waiting for the command key.
    Prefix,
    /// Leave the console screen.
    Leave,
    /// Switch to screen `n` (1-9).
    Screen(u8),
    /// Lock pocketops.
    Lock,
    /// BREAK requested; ask the user to confirm with `y`.
    ConfirmBreak,
    /// BREAK confirmed: send it.
    Break,
    /// Toggle the screen's fit (zoomed window / full 80×24).
    Zoom,
    /// Scroll back (`true`) or forward one page.
    Page(bool),
    /// A prefix command was cancelled; nothing sent.
    Cancelled,
}

/// The prefix key: Ctrl-T.
pub const PREFIX: char = 't';

/// What the key handler is waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Waiting {
    /// Normal typing.
    #[default]
    Nothing,
    /// A command key after Ctrl-T.
    Command,
    /// `y` to confirm BREAK.
    BreakConfirm,
}

/// Turns keys into [`Action`]s.
#[derive(Debug, Clone, Default)]
pub struct Keys {
    waiting: Waiting,
}

/// The bytes a key sends, VT100/xterm style. `None` for a key that sends
/// nothing (a Ctrl combination with no control code).
#[must_use]
pub fn bytes(key: Key) -> Option<Vec<u8>> {
    Some(match key {
        Key::Char(c) => c.to_string().into_bytes(),
        Key::Ctrl(c) => {
            let c = c.to_ascii_lowercase();
            match c {
                'a'..='z' => vec![c as u8 - b'a' + 1],
                '@' | ' ' => vec![0],
                '[' => vec![0x1b],
                '\\' => vec![0x1c],
                ']' => vec![0x1d],
                '^' => vec![0x1e],
                '_' => vec![0x1f],
                _ => return None,
            }
        }
        Key::Enter => b"\r".to_vec(),
        Key::Backspace => vec![0x7f],
        Key::Tab => b"\t".to_vec(),
        Key::Escape => vec![0x1b],
        Key::Up => b"\x1b[A".to_vec(),
        Key::Down => b"\x1b[B".to_vec(),
        Key::Right => b"\x1b[C".to_vec(),
        Key::Left => b"\x1b[D".to_vec(),
        Key::Home => b"\x1b[H".to_vec(),
        Key::End => b"\x1b[F".to_vec(),
        Key::Delete => b"\x1b[3~".to_vec(),
        Key::PageUp => b"\x1b[5~".to_vec(),
        Key::PageDown => b"\x1b[6~".to_vec(),
    })
}

impl Keys {
    /// What the handler is waiting for (for the screen's prompt).
    #[must_use]
    pub const fn waiting(&self) -> Waiting {
        self.waiting
    }

    /// Handle one key.
    pub fn on(&mut self, key: Key) -> Action {
        let is_prefix = matches!(key, Key::Ctrl(c) if c.eq_ignore_ascii_case(&PREFIX));
        match std::mem::take(&mut self.waiting) {
            Waiting::Nothing if is_prefix => {
                self.waiting = Waiting::Command;
                Action::Prefix
            }
            Waiting::Nothing => bytes(key).map_or(Action::Cancelled, Action::Send),
            Waiting::Command => match key {
                _ if is_prefix => Action::Send(vec![0x14]),
                Key::Char('q' | 'Q') => Action::Leave,
                Key::Char('l' | 'L') => Action::Lock,
                Key::Char(d @ '1'..='9') => Action::Screen(d as u8 - b'0'),
                Key::Char('z' | 'Z') => Action::Zoom,
                Key::PageUp => Action::Page(true),
                Key::PageDown => Action::Page(false),
                Key::Char('b' | 'B') => {
                    self.waiting = Waiting::BreakConfirm;
                    Action::ConfirmBreak
                }
                _ => Action::Cancelled,
            },
            Waiting::BreakConfirm => match key {
                Key::Char('y' | 'Y') => Action::Break,
                _ => Action::Cancelled,
            },
        }
    }

    /// Forget a half-typed command (on leaving the screen or locking).
    pub fn reset(&mut self) {
        self.waiting = Waiting::Nothing;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_arrows_are_the_letters_under_the_fn_arrows() {
        assert_eq!(Key::Char('f').plain_arrows(), Key::Up);
        assert_eq!(Key::Char('x').plain_arrows(), Key::Down);
        assert_eq!(Key::Char('z').plain_arrows(), Key::Left);
        assert_eq!(Key::Char('c').plain_arrows(), Key::Right);
        // Only those four, lower case: everything else is unchanged.
        for k in [
            Key::Char('F'),
            Key::Char('j'),
            Key::Char(' '),
            Key::Enter,
            Key::Up,
        ] {
            assert_eq!(k.plain_arrows(), k);
        }
    }

    #[test]
    fn typing_goes_to_the_device() {
        let mut k = Keys::default();
        assert_eq!(k.on(Key::Char('l')), Action::Send(b"l".to_vec()));
        assert_eq!(k.on(Key::Char('é')), Action::Send("é".as_bytes().to_vec()));
        assert_eq!(k.on(Key::Enter), Action::Send(b"\r".to_vec()));
        assert_eq!(k.on(Key::Ctrl('c')), Action::Send(vec![3]));
        assert_eq!(k.on(Key::Ctrl('D')), Action::Send(vec![4]));
        assert_eq!(k.on(Key::Ctrl(']')), Action::Send(vec![0x1d]));
        assert_eq!(k.on(Key::Up), Action::Send(b"\x1b[A".to_vec()));
        assert_eq!(k.on(Key::Ctrl('1')), Action::Cancelled);
    }

    #[test]
    fn prefix_commands() {
        let mut k = Keys::default();
        let after = |k: &mut Keys, key| {
            assert_eq!(k.on(Key::Ctrl('t')), Action::Prefix);
            assert_eq!(k.waiting(), Waiting::Command);
            k.on(key)
        };
        assert_eq!(after(&mut k, Key::Char('q')), Action::Leave);
        assert_eq!(after(&mut k, Key::Char('l')), Action::Lock);
        assert_eq!(after(&mut k, Key::Char('3')), Action::Screen(3));
        assert_eq!(after(&mut k, Key::Char('z')), Action::Zoom);
        assert_eq!(after(&mut k, Key::PageUp), Action::Page(true));
        assert_eq!(after(&mut k, Key::PageDown), Action::Page(false));
        // Without the prefix, Page Up goes to the device as usual.
        assert_eq!(k.on(Key::PageUp), Action::Send(b"\x1b[5~".to_vec()));
        assert_eq!(after(&mut k, Key::Ctrl('t')), Action::Send(vec![0x14]));
        assert_eq!(after(&mut k, Key::Char('x')), Action::Cancelled);
        assert_eq!(after(&mut k, Key::Char('0')), Action::Cancelled);
        assert_eq!(k.waiting(), Waiting::Nothing);
        // After a cancelled command, typing goes through again.
        assert_eq!(k.on(Key::Char('x')), Action::Send(b"x".to_vec()));
    }

    #[test]
    fn break_needs_an_explicit_yes() {
        let mut k = Keys::default();
        k.on(Key::Ctrl('t'));
        assert_eq!(k.on(Key::Char('b')), Action::ConfirmBreak);
        assert_eq!(k.waiting(), Waiting::BreakConfirm);
        assert_eq!(k.on(Key::Enter), Action::Cancelled, "Enter is not a yes");
        k.on(Key::Ctrl('t'));
        k.on(Key::Char('b'));
        assert_eq!(k.on(Key::Char('n')), Action::Cancelled);
        k.on(Key::Ctrl('t'));
        k.on(Key::Char('b'));
        assert_eq!(k.on(Key::Char('y')), Action::Break);
        k.on(Key::Ctrl('t'));
        k.reset();
        assert_eq!(k.on(Key::Char('q')), Action::Send(b"q".to_vec()));
    }
}
