//! The unlock flow: collect a PIN or passphrase from key presses, hand it to
//! the caller to decrypt the secret store, and slow down repeated guesses.
//!
//! This is pure state: time comes in as a parameter and decryption happens in
//! the caller, so the whole flow is unit-testable. The typed input is zeroed
//! when it is submitted, cleared or dropped.
//!
//! The backoff only slows someone guessing on the device itself. It does not
//! protect a copied store file (see [`crate::secrets`] for the threat model).

use std::time::{Duration, Instant};

use secrecy::SecretString;
use zeroize::Zeroizing;

/// Longest PIN or passphrase accepted.
pub const MAX_INPUT: usize = 64;
/// Failures allowed before backoff starts.
const FREE_ATTEMPTS: u32 = 2;
/// Longest wait between attempts.
const MAX_BACKOFF: Duration = Duration::from_mins(5);

/// A key press relevant to unlocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// A printable character.
    Char(char),
    /// Delete the last character.
    Backspace,
    /// Submit.
    Enter,
    /// Clear the input.
    Escape,
}

/// What the caller should do after a key press.
#[derive(Debug)]
pub enum Action {
    /// Nothing to do; redraw.
    None,
    /// Try to decrypt the store with this passphrase, then call
    /// [`Unlocker::report_failure`] or [`Unlocker::report_error`] if it fails.
    Submit(SecretString),
}

/// Status line shown under the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// No message: prompt for input.
    Prompt,
    /// The last attempt was wrong.
    Wrong {
        /// Failures so far.
        failures: u32,
    },
    /// The store could not be used for a reason other than a wrong PIN
    /// (corrupt, missing, key-derivation settings out of bounds).
    Error(String),
}

/// Everything the unlock screen needs to draw. Never contains the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// Number of characters typed (drawn as masks).
    pub typed: usize,
    /// Status line.
    pub message: Message,
    /// Time left before input is accepted again.
    pub wait: Option<Duration>,
}

/// Unlock state machine.
pub struct Unlocker {
    input: Zeroizing<String>,
    failures: u32,
    blocked_until: Option<Instant>,
    message: Message,
}

impl Default for Unlocker {
    fn default() -> Self {
        Self {
            input: Zeroizing::new(String::new()),
            failures: 0,
            blocked_until: None,
            message: Message::Prompt,
        }
    }
}

impl std::fmt::Debug for Unlocker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocker")
            .field("typed", &self.input.chars().count())
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

/// Wait imposed after `failures` wrong attempts: none for the first two, then
/// 5 s doubling up to five minutes.
#[must_use]
pub fn backoff(failures: u32) -> Duration {
    if failures <= FREE_ATTEMPTS {
        return Duration::ZERO;
    }
    let steps = (failures - FREE_ATTEMPTS - 1).min(16);
    Duration::from_secs(5u64 << steps).min(MAX_BACKOFF)
}

impl Unlocker {
    /// A fresh unlock screen.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn wait(&self, now: Instant) -> Option<Duration> {
        self.blocked_until
            .and_then(|until| until.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }

    /// Handle a key press. Input is ignored while a backoff is running.
    pub fn handle(&mut self, key: Key, now: Instant) -> Action {
        if self.wait(now).is_some() {
            return Action::None;
        }
        match key {
            Key::Char(c) if !c.is_control() && self.input.chars().count() < MAX_INPUT => {
                self.input.push(c);
                Action::None
            }
            Key::Backspace => {
                self.input.pop();
                Action::None
            }
            Key::Escape => {
                self.input.clear();
                Action::None
            }
            Key::Enter if !self.input.is_empty() => {
                // Move the input out; the Zeroizing wrapper wipes the old buffer.
                let typed = std::mem::replace(&mut self.input, Zeroizing::new(String::new()));
                Action::Submit(SecretString::from(typed.as_str().to_owned()))
            }
            Key::Char(_) | Key::Enter => Action::None,
        }
    }

    /// Record a wrong passphrase and start the backoff.
    pub fn report_failure(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.message = Message::Wrong {
            failures: self.failures,
        };
        let wait = backoff(self.failures);
        self.blocked_until = (!wait.is_zero()).then(|| now + wait);
    }

    /// Record a non-passphrase error (no backoff: retrying won't help).
    pub fn report_error(&mut self, error: impl std::fmt::Display) {
        self.message = Message::Error(error.to_string());
    }

    /// What to draw.
    #[must_use]
    pub fn view(&self, now: Instant) -> View {
        View {
            typed: self.input.chars().count(),
            message: self.message.clone(),
            wait: self.wait(now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    fn type_str(u: &mut Unlocker, s: &str, now: Instant) {
        for c in s.chars() {
            assert!(matches!(u.handle(Key::Char(c), now), Action::None));
        }
    }

    #[test]
    fn typing_then_enter_submits_and_clears_the_input() {
        let now = Instant::now();
        let mut u = Unlocker::new();
        type_str(&mut u, "12345", now);
        u.handle(Key::Backspace, now);
        assert_eq!(u.view(now).typed, 4);
        let Action::Submit(pass) = u.handle(Key::Enter, now) else {
            panic!("expected submit");
        };
        assert_eq!(pass.expose_secret(), "1234");
        assert_eq!(u.view(now).typed, 0);
    }

    #[test]
    fn empty_enter_escape_control_chars_and_overlong_input_do_nothing() {
        let now = Instant::now();
        let mut u = Unlocker::new();
        assert!(matches!(u.handle(Key::Enter, now), Action::None));
        u.handle(Key::Char('\u{7}'), now);
        assert_eq!(u.view(now).typed, 0);
        type_str(&mut u, &"x".repeat(MAX_INPUT + 5), now);
        assert_eq!(u.view(now).typed, MAX_INPUT);
        u.handle(Key::Escape, now);
        assert_eq!(u.view(now).typed, 0);
    }

    #[test]
    fn backoff_starts_after_two_failures_doubles_and_caps() {
        assert_eq!(backoff(1), Duration::ZERO);
        assert_eq!(backoff(2), Duration::ZERO);
        assert_eq!(backoff(3), Duration::from_secs(5));
        assert_eq!(backoff(4), Duration::from_secs(10));
        assert_eq!(backoff(5), Duration::from_secs(20));
        assert_eq!(backoff(20), MAX_BACKOFF);
        assert_eq!(backoff(u32::MAX), MAX_BACKOFF);
    }

    #[test]
    fn input_is_ignored_during_backoff_and_accepted_after() {
        let t0 = Instant::now();
        let mut u = Unlocker::new();
        for _ in 0..3 {
            u.report_failure(t0);
        }
        assert_eq!(u.view(t0).message, Message::Wrong { failures: 3 });
        assert_eq!(u.view(t0).wait, Some(Duration::from_secs(5)));
        type_str(&mut u, "99", t0);
        assert_eq!(u.view(t0).typed, 0, "typing must be blocked");

        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(u.view(t1).wait, None);
        type_str(&mut u, "99", t1);
        assert_eq!(u.view(t1).typed, 2);
    }

    #[test]
    fn errors_do_not_start_a_backoff() {
        let now = Instant::now();
        let mut u = Unlocker::new();
        u.report_error("secret store is corrupt");
        let v = u.view(now);
        assert_eq!(v.message, Message::Error("secret store is corrupt".into()));
        assert_eq!(v.wait, None);
    }

    mod fuzz {
        //! Any key sequence keeps the state machine consistent: input never
        //! exceeds the limit, submissions are non-empty, nothing panics.
        use super::*;
        use proptest::prelude::*;

        fn key() -> impl Strategy<Value = Key> {
            prop_oneof![
                any::<char>().prop_map(Key::Char),
                Just(Key::Backspace),
                Just(Key::Enter),
                Just(Key::Escape),
            ]
        }

        proptest! {
            #[test]
            fn any_key_sequence_keeps_invariants(
                keys in prop::collection::vec(key(), 0..300),
                failures in prop::collection::vec(any::<bool>(), 0..300),
            ) {
                let t0 = Instant::now();
                let mut u = Unlocker::new();
                for (i, k) in keys.into_iter().enumerate() {
                    let now = t0 + Duration::from_secs(u64::try_from(i).unwrap() * 7);
                    if let Action::Submit(p) = u.handle(k, now) {
                        prop_assert!(!p.expose_secret().is_empty());
                        prop_assert!(p.expose_secret().chars().count() <= MAX_INPUT);
                        if failures.get(i).copied().unwrap_or(false) {
                            u.report_failure(now);
                        }
                    }
                    let v = u.view(now);
                    prop_assert!(v.typed <= MAX_INPUT);
                    prop_assert!(v.wait.is_none_or(|w| w <= MAX_BACKOFF));
                }
            }
        }
    }

    #[test]
    fn debug_never_shows_the_input() {
        let now = Instant::now();
        let mut u = Unlocker::new();
        type_str(&mut u, "s3cret", now);
        let dbg = format!("{u:?}");
        assert!(!dbg.contains("s3cret") && dbg.contains("typed: 6"), "{dbg}");
    }
}
