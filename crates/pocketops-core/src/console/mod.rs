//! CONSOLE: an interactive serial terminal for recovery work, for example
//! logging in on a node whose network a bad port profile cut off.
//!
//! This is the one interactive feature in pocketops (SECURITY.md rule 1): it
//! sends **only keys the user types** over a cable the user plugged in.
//! Nothing is sent on its own (no answers to terminal queries, nothing on
//! open), BREAK needs a confirm, nothing is logged, and locking wipes the
//! screen and scrollback. See `docs/console.md`.
//!
//! - [`serial`]: the port (raw 8N1, exclusive, short read timeout).
//! - [`term`]: the 80×24 grid fed by the device's output.
//! - [`keys`]: keys to bytes, and the Ctrl-T command prefix.
//! - [`Session`]: the three together.

pub mod keys;
pub mod serial;
pub mod term;

use std::path::Path;
use std::time::Instant;

use keys::{Action, Key, Keys};
use serial::{Port, SerialError};
use term::Term;

/// What a key did, for the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Bytes were sent (light the TX indicator).
    Sent,
    /// Nothing sent; the prompt may have changed (prefix, BREAK confirm).
    Nothing,
    /// BREAK was sent.
    BreakSent,
    /// Leave the console screen.
    Leave,
    /// Switch to screen `n`.
    Screen(u8),
    /// Lock pocketops (the session has already wiped itself).
    Lock,
    /// Toggle the screen's fit.
    Zoom,
    /// Scroll back (`true`) or forward one page.
    Page(bool),
}

/// An open console: port, terminal and key handler.
#[derive(Debug)]
pub struct Session {
    port: Port,
    term: Term,
    keys: Keys,
    last_tx: Option<Instant>,
}

impl Session {
    /// Open `device` at `baud`.
    ///
    /// # Errors
    /// Any [`SerialError`].
    pub fn open(device: &Path, baud: u32) -> Result<Self, SerialError> {
        Ok(Self {
            port: Port::open(device, baud)?,
            term: Term::new(),
            keys: Keys::default(),
            last_tx: None,
        })
    }

    /// Read what the device sent (waiting at most about 100 ms) into the
    /// terminal. Returns whether anything arrived.
    ///
    /// # Errors
    /// [`SerialError::Gone`] when unplugged.
    pub fn pump(&mut self) -> Result<bool, SerialError> {
        let mut buf = [0u8; 4096];
        let n = self.port.read(&mut buf)?;
        self.term.feed(&buf[..n]);
        Ok(n > 0)
    }

    /// Handle a key typed on the console screen.
    ///
    /// # Errors
    /// [`SerialError`] if sending fails.
    pub fn key(&mut self, key: Key) -> Result<Outcome, SerialError> {
        Ok(match self.keys.on(key) {
            Action::Send(bytes) => {
                self.port.write_all(&bytes)?;
                self.last_tx = Some(Instant::now());
                Outcome::Sent
            }
            Action::Break => {
                self.port.send_break()?;
                self.last_tx = Some(Instant::now());
                Outcome::BreakSent
            }
            Action::Prefix | Action::ConfirmBreak | Action::Cancelled => Outcome::Nothing,
            Action::Leave => Outcome::Leave,
            Action::Screen(n) => Outcome::Screen(n),
            Action::Zoom => Outcome::Zoom,
            Action::Page(back) => Outcome::Page(back),
            Action::Lock => {
                self.wipe();
                Outcome::Lock
            }
        })
    }

    /// The terminal, for drawing.
    #[must_use]
    pub const fn term(&self) -> &Term {
        &self.term
    }

    /// Whether the key handler is waiting for a command or a BREAK confirm.
    #[must_use]
    pub const fn waiting(&self) -> keys::Waiting {
        self.keys.waiting()
    }

    /// When bytes were last sent, for the TX indicator.
    #[must_use]
    pub const fn last_tx(&self) -> Option<Instant> {
        self.last_tx
    }

    /// Wipe the screen, scrollback and any half-typed command. Called on
    /// lock; dropping the session closes the port.
    pub fn wipe(&mut self) {
        self.term.wipe();
        self.keys.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    fn pty() -> (OwnedFd, PathBuf) {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        (
            master,
            PathBuf::from(std::ffi::OsStr::from_bytes(name.as_bytes())),
        )
    }

    fn drain(master: &OwnedFd) -> Vec<u8> {
        let fl = rustix::fs::fcntl_getfl(master).unwrap();
        rustix::fs::fcntl_setfl(master, fl | rustix::fs::OFlags::NONBLOCK).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut buf = [0u8; 256];
        rustix::io::read(master, &mut buf).map_or_else(|_| Vec::new(), |n| buf[..n].to_vec())
    }

    #[test]
    fn device_output_reaches_the_screen_and_only_typed_keys_go_out() {
        let (master, path) = pty();
        let mut s = Session::open(&path, 115_200).unwrap();
        // The device asks for the cursor position: pocketops must not answer.
        rustix::io::write(&master, b"login: \x1b[6n").unwrap();
        while !s.pump().unwrap() {}
        let first: String = s.term().row(0).iter().map(|c| c.ch).collect();
        assert!(first.starts_with("login:"));
        assert_eq!(drain(&master), b"", "no automatic reply");
        assert!(s.last_tx().is_none());

        assert_eq!(s.key(Key::Char('r')).unwrap(), Outcome::Sent);
        assert_eq!(s.key(Key::Ctrl('t')).unwrap(), Outcome::Nothing);
        assert_eq!(
            s.key(Key::Char('x')).unwrap(),
            Outcome::Nothing,
            "cancelled"
        );
        assert_eq!(drain(&master), b"r");
        assert!(s.last_tx().is_some());
    }

    #[test]
    fn lock_wipes_the_session() {
        let (master, path) = pty();
        let mut s = Session::open(&path, 115_200).unwrap();
        rustix::io::write(&master, b"enable secret 5 $1$abc\r\n").unwrap();
        while !s.pump().unwrap() {}
        s.key(Key::Ctrl('t')).unwrap();
        assert_eq!(s.key(Key::Char('l')).unwrap(), Outcome::Lock);
        assert!(s.term().row(0).iter().all(|c| c.ch == ' '));
        assert_eq!(drain(&master), b"");
    }
}
