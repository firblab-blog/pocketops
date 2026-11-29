//! `pocketops --setup`: the setup wizard on the device's screen. The launch
//! script starts it in its own unit, the only one that may write the config
//! directory.
//!
//! - [`Ui`] turns keys into the wizard's answers for the question on
//!   screen.
//! - [`setup_loop`] runs the wizard. Connection tests, unlocking and saving
//!   run on short-lived threads; keys pressed meanwhile are dropped, so
//!   nothing typed during a wait answers the next question.
//! - The setup lock is taken first, so setup over SSH can't run at the same
//!   time.

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};

use pocketops_core::console::keys::Key;
use pocketops_core::secrets::{SecretStore, SecretsError, StoreKey};
use pocketops_core::setup::draft::serial_devices;
use pocketops_core::setup::persist::{self, ConfigDir};
use pocketops_core::setup::wizard::{Answer, Ask, Effect, Question, Wizard};
use pocketops_core::setup::{SetupError, TestOutcome, probe};
use pocketops_core::unlock::backoff;
use pocketops_fb::frame::Frame;
use pocketops_fb::screens::setup::{self, Editor, EditorAction};
use secrecy::SecretString;

use crate::handoff::Handoff;
use crate::setup_cli::Outcome;
use crate::shell::{MAX_STORE, Paths, read_limited};

/// What the question on screen is showing and what has been typed.
#[derive(Debug)]
pub struct Ui {
    q: Question,
    editor: Editor,
    cursor: usize,
    busy: bool,
}

impl Ui {
    /// Show `q`.
    #[must_use]
    pub fn new(q: Question) -> Self {
        let mut ui = Self {
            q: q.clone(),
            editor: Editor::default(),
            cursor: 0,
            busy: false,
        };
        ui.show(q);
        ui
    }

    /// The question on screen.
    #[must_use]
    pub fn question(&self) -> &Question {
        &self.q
    }

    /// Show the next question. Text refused with an error stays in the
    /// field, so a long URL is fixed rather than typed again.
    pub fn show(&mut self, q: Question) {
        let keep = q.error.is_some()
            && q.title == self.q.title
            && matches!(q.kind, Ask::Text { .. })
            && matches!(self.q.kind, Ask::Text { .. });
        self.busy = false;
        self.cursor = match &q.kind {
            Ask::Choose { default, .. } => *default,
            Ask::Confirm { default } => usize::from(!default),
            _ => 0,
        };
        if !keep {
            self.editor = match &q.kind {
                Ask::Text { default } => Editor::with_text(default.as_deref().unwrap_or(""), false),
                Ask::Secret | Ask::NewPassphrase | Ask::Passphrase => Editor::new(true),
                _ => Editor::default(),
            };
        }
        self.q = q;
    }

    /// Show `q` while work runs; keys are ignored until the next
    /// [`Ui::show`].
    pub fn wait(&mut self, q: Question) {
        self.editor.clear();
        self.q = q;
        self.busy = true;
    }

    /// Whether work is running.
    #[must_use]
    pub fn busy(&self) -> bool {
        self.busy
    }

    fn items(&self) -> usize {
        match &self.q.kind {
            Ask::Choose { options, .. } | Ask::MultiChoose { options, .. } => options.len(),
            Ask::Confirm { .. } => 2,
            Ask::Review { lines } => setup::review_lines(lines).len(),
            _ => 0,
        }
    }

    fn move_cursor(&mut self, down: bool) {
        let len = self.items();
        self.cursor = if down {
            (self.cursor + 1).min(len.saturating_sub(1))
        } else {
            self.cursor.saturating_sub(1)
        };
    }

    /// Handle a key: the answer to send, if it completes one.
    pub fn key(&mut self, key: Key) -> Option<Answer> {
        if self.busy {
            return None;
        }
        if key == Key::Ctrl('q') {
            return Some(Answer::Cancel);
        }
        // Lists take f/z/x/c as the arrows (no Fn); text fields type them.
        let nav = key.plain_arrows();
        match &mut self.q.kind {
            Ask::Testing { .. } => None,
            Ask::Text { .. } => match self.editor.on(key) {
                EditorAction::Submit => Some(Answer::Text(self.editor.text().to_owned())),
                EditorAction::Back => Some(Answer::Back),
                EditorAction::Cancel => Some(Answer::Cancel),
                EditorAction::Edit => None,
            },
            Ask::Secret | Ask::NewPassphrase | Ask::Passphrase => match self.editor.on(key) {
                EditorAction::Submit => {
                    let s = SecretString::from(self.editor.text().to_owned());
                    self.editor.clear();
                    Some(Answer::Secret(s))
                }
                EditorAction::Back => {
                    self.editor.clear();
                    Some(Answer::Back)
                }
                EditorAction::Cancel => Some(Answer::Cancel),
                EditorAction::Edit => None,
            },
            Ask::MultiChoose { options, selected } => match nav {
                Key::Char(' ') => {
                    selected.resize(options.len(), false);
                    if let Some(s) = selected.get_mut(self.cursor) {
                        *s = !*s;
                    }
                    None
                }
                Key::Enter => {
                    let mut flags = selected.clone();
                    flags.resize(options.len(), false);
                    Some(Answer::Choices(flags))
                }
                _ => self.list_key(nav),
            },
            Ask::Choose { options, .. } => match nav {
                Key::Enter if !options.is_empty() => Some(Answer::Choice(self.cursor)),
                _ => self.list_key(nav),
            },
            Ask::Confirm { .. } => match nav {
                Key::Char('y' | 'Y') => Some(Answer::Yes),
                Key::Char('n' | 'N') => Some(Answer::No),
                Key::Enter => Some(if self.cursor == 0 {
                    Answer::Yes
                } else {
                    Answer::No
                }),
                _ => self.list_key(nav),
            },
            // A fingerprint is confirmed only with `y`: Enter is too easy
            // to press without comparing.
            Ask::Fingerprint { .. } => match key {
                Key::Char('y' | 'Y') => Some(Answer::Yes),
                Key::Char('n' | 'N') => Some(Answer::No),
                Key::Escape => Some(Answer::Back),
                _ => None,
            },
            Ask::Review { .. } => match nav {
                Key::Enter | Key::Char('y' | 'Y') => Some(Answer::Yes),
                _ => self.list_key(nav),
            },
        }
    }

    fn list_key(&mut self, key: Key) -> Option<Answer> {
        match key {
            Key::Up | Key::Left => self.move_cursor(false),
            Key::Down | Key::Right => self.move_cursor(true),
            Key::Escape | Key::Backspace => return Some(Answer::Back),
            _ => {}
        }
        None
    }

    /// Draw the question.
    pub fn draw(&self, frame: &mut Frame) {
        let Ok(()) = setup::draw(frame, &self.q, &self.editor, self.cursor);
    }
}

/// A message to the setup loop.
#[derive(Debug)]
pub enum SetupMsg {
    /// A key.
    Key(Key),
    /// A connection test finished.
    Tested(String, TestOutcome),
    /// An unlock attempt finished; `wrong` for a wrong passphrase (only
    /// those slow down further attempts).
    Unlocked {
        /// The store, or a safe reason.
        result: Result<SecretStore, String>,
        /// The passphrase was wrong.
        wrong: bool,
    },
    /// A wrong passphrase: the answer comes after this backoff (the
    /// `n`th failure's wait), shown meanwhile.
    Backoff(u32),
    /// A save finished.
    Saved(Result<Option<StoreKey>, SetupError>),
    /// Something setup can't run without failed (the keyboard).
    Fatal(String),
}

fn waiting(title: &str) -> Question {
    Question {
        title: title.into(),
        body: Vec::new(),
        kind: Ask::Testing {
            source: String::new(),
        },
        error: None,
        warning: None,
    }
}

/// Shown while the `failures`th wrong passphrase's backoff runs; `None`
/// for the free attempts.
fn backoff_notice(failures: u32) -> Option<Question> {
    let wait = backoff(failures);
    (!wait.is_zero()).then(|| Question {
        title: "Wrong passphrase".into(),
        body: vec![format!(
            "Wait {} s before the next try.",
            wait.as_secs().max(1)
        )],
        ..waiting("")
    })
}

/// Decrypt the store; wrong passphrases after the free attempts wait
/// before answering, as on the unlock screen, and say so first.
fn unlock(
    path: &Path,
    pass: &SecretString,
    failures: u32,
    tx: &Sender<SetupMsg>,
) -> (Result<SecretStore, String>, bool) {
    let mut wrong = false;
    let r = read_limited(path, MAX_STORE)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
        .and_then(|b| {
            SecretStore::decrypt(&b, pass).map_err(|e| {
                wrong = matches!(e, SecretsError::WrongPassphrase);
                e.to_string()
            })
        });
    if wrong {
        let wait = backoff(failures + 1);
        if !wait.is_zero() {
            let _ = tx.send(SetupMsg::Backoff(failures + 1));
            std::thread::sleep(wait);
        }
    }
    (r, wrong)
}

/// Setup can't open (another setup holds the lock): say why on the screen
/// until a key is pressed, so the device doesn't just go back silently.
/// Returns the reason.
fn refused(
    why: &str,
    rx: &Receiver<SetupMsg>,
    show: &mut impl FnMut(&Frame, bool) -> std::io::Result<()>,
) -> String {
    let ui = Ui::new(Question {
        title: "Can't open setup".into(),
        body: vec![
            format!("{why}."),
            "Finish or close the other setup first.".into(),
        ],
        kind: Ask::Choose {
            options: vec!["back".into()],
            default: 0,
        },
        error: None,
        warning: None,
    });
    let mut frame = Frame::new();
    ui.draw(&mut frame);
    if show(&frame, false).is_ok() {
        while let Ok(msg) = rx.recv() {
            if matches!(msg, SetupMsg::Key(_) | SetupMsg::Fatal(_)) {
                break;
            }
        }
    }
    let _ = show(&Frame::new(), true);
    why.to_owned()
}

/// Run `f` on a short-lived thread and send its result to the loop.
fn work(tx: &Sender<SetupMsg>, f: impl FnOnce() -> SetupMsg + Send + 'static) {
    let tx = tx.clone();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
}

/// The store at `path` opened with a handed-over key, or `None` (no file,
/// too large, or a key for another store): setup then asks as usual.
fn open_with_key(path: &Path, key: &StoreKey) -> Option<SecretStore> {
    let bytes = read_limited(path, MAX_STORE).ok()?;
    SecretStore::decrypt_with_key(&bytes, key).ok()
}

/// Run the wizard until it saves or the user leaves. `show` gets every
/// frame and whether work is running (keys are ignored then). A store key
/// waiting in `handoff` (from the app, U5) opens the store instead of the
/// passphrase; after a save, the saved store's key is left there for the
/// app.
///
/// # Errors
/// The setup lock is held elsewhere, a [`SetupMsg::Fatal`] reason, or
/// `show`'s error.
#[allow(clippy::too_many_lines)] // one arm per message and effect reads best as a table
pub fn setup_loop(
    paths: &Paths,
    w: Wizard,
    handoff: &dyn Handoff,
    tx: &Sender<SetupMsg>,
    rx: &Receiver<SetupMsg>,
    mut show: impl FnMut(&Frame, bool) -> std::io::Result<()>,
) -> Result<Outcome, String> {
    let dir = Arc::new(ConfigDir::from_paths(&paths.config, &paths.store));
    let lock = match persist::lock(&dir) {
        Ok(l) => Arc::new(l),
        Err(e) => return Err(refused(&e.to_string(), rx, &mut show)),
    };
    let mut w = w.with_serial_devices(serial_devices(Path::new("/dev")));
    // Taken whether or not it is needed: a key is used once.
    if let Some(key) = handoff.take()
        && let Some(store) = open_with_key(&paths.store, &key)
    {
        w.unlocked_with_key(store, key);
    }
    let mut ui = Ui::new(w.question());
    // The saved store's key, handed to the app once setup is done.
    let mut saved_key: Option<StoreKey> = None;
    let mut frame = Frame::new();
    let mut failures = 0u32;
    // A save that wrote the store but not the config, not yet finished.
    let mut halfway = false;
    let mut redraw = |ui: &Ui, show: &mut dyn FnMut(&Frame, bool) -> std::io::Result<()>| {
        ui.draw(&mut frame);
        show(&frame, ui.busy()).map_err(|e| format!("framebuffer: {e}"))
    };
    redraw(&ui, &mut show)?;
    loop {
        let msg = rx
            .recv()
            .map_err(|_| "internal channel closed".to_owned())?;
        let effects = match msg {
            SetupMsg::Key(k) => {
                if let Some(a) = ui.key(k) {
                    w.answer(a)
                } else {
                    redraw(&ui, &mut show)?;
                    continue;
                }
            }
            SetupMsg::Tested(name, outcome) => w.tested(&name, outcome),
            SetupMsg::Unlocked { result, wrong } => {
                if wrong {
                    failures += 1;
                }
                w.unlocked(result)
            }
            SetupMsg::Saved(r) => {
                // A failed save leaves `halfway` as it was.
                if r.is_ok() || matches!(r, Err(SetupError::Mismatched { .. })) {
                    halfway = r.is_err();
                }
                saved_key = r.as_ref().ok().cloned().flatten();
                w.saved(r.map(|_| ()))
            }
            SetupMsg::Backoff(n) => {
                if let Some(q) = backoff_notice(n) {
                    ui.wait(q);
                }
                redraw(&ui, &mut show)?;
                continue;
            }
            SetupMsg::Fatal(e) => return Err(e),
        };
        let mut started = false;
        for effect in effects {
            match effect {
                Effect::Test { name, cfg, store } => {
                    work(tx, move || {
                        let outcome = probe::test_source(&cfg, &name, &store);
                        drop(store);
                        SetupMsg::Tested(name, outcome)
                    });
                    started = true;
                }
                Effect::Unlock { pass } => {
                    let (path, tries, feed) = (paths.store.clone(), failures, tx.clone());
                    work(tx, move || {
                        let (result, wrong) = unlock(&path, &pass, tries, &feed);
                        drop(pass);
                        SetupMsg::Unlocked { result, wrong }
                    });
                    ui.wait(waiting("Unlocking…"));
                    started = true;
                }
                Effect::Save { cfg, store, seal } => {
                    let (lock, dir) = (Arc::clone(&lock), Arc::clone(&dir));
                    work(tx, move || {
                        let r = persist::save(&lock, &dir, &cfg, &store, seal.as_ref());
                        drop((store, seal));
                        SetupMsg::Saved(r)
                    });
                    started = true;
                }
                e @ (Effect::Done | Effect::Quit) => {
                    if matches!(e, Effect::Done)
                        && let Some(key) = saved_key.take()
                    {
                        handoff.give(&key);
                    }
                    let _ = show(&Frame::new(), true);
                    return Ok(match e {
                        Effect::Done => Outcome::Saved,
                        _ if halfway => Outcome::Incomplete,
                        _ => Outcome::Quit,
                    });
                }
            }
        }
        if started {
            if !ui.busy() {
                // Testing and saving have their own question.
                ui.wait(w.question());
            }
        } else {
            ui.show(w.question());
        }
        redraw(&ui, &mut show)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(kind: Ask) -> Question {
        Question {
            title: "t".into(),
            body: Vec::new(),
            kind,
            error: None,
            warning: None,
        }
    }

    fn strings(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("o{i}")).collect()
    }

    #[test]
    fn lists_move_choose_and_go_back() {
        let mut ui = Ui::new(q(Ask::Choose {
            options: strings(3),
            default: 1,
        }));
        assert!(ui.key(Key::Down).is_none());
        assert!(ui.key(Key::Down).is_none(), "stops at the end");
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Choice(2))));
        assert!(matches!(ui.key(Key::Escape), Some(Answer::Back)));
        assert!(matches!(ui.key(Key::Ctrl('q')), Some(Answer::Cancel)));
    }

    #[test]
    fn lists_move_with_the_plain_letters_under_the_fn_arrows() {
        // f/x (and z/c) move without Fn on screens that only move and choose.
        let mut ui = Ui::new(q(Ask::Choose {
            options: strings(3),
            default: 0,
        }));
        ui.key(Key::Char('x'));
        ui.key(Key::Char('c'));
        ui.key(Key::Char('f'));
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Choice(1))));

        let mut ui = Ui::new(q(Ask::MultiChoose {
            options: strings(2),
            selected: vec![false, false],
        }));
        ui.key(Key::Char('x'));
        ui.key(Key::Char(' '));
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Choices(f)) if f == [false, true]));

        let mut ui = Ui::new(q(Ask::Confirm { default: false }));
        ui.key(Key::Char('z'));
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Yes)));

        let mut ui = Ui::new(q(Ask::Review { lines: strings(3) }));
        assert!(ui.key(Key::Char('x')).is_none(), "moves, doesn't answer");
    }

    #[test]
    fn letters_under_the_fn_arrows_are_typed_in_text_fields() {
        let mut ui = Ui::new(q(Ask::Text { default: None }));
        for c in ['f', 'x', 'z', 'c'] {
            ui.key(Key::Char(c));
        }
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Text(t)) if t == "fxzc"));
    }

    #[test]
    fn space_toggles_and_enter_sends_every_flag() {
        let mut ui = Ui::new(q(Ask::MultiChoose {
            options: strings(3),
            selected: vec![true, false, false],
        }));
        ui.key(Key::Char(' '));
        ui.key(Key::Down);
        ui.key(Key::Down);
        ui.key(Key::Char(' '));
        match ui.key(Key::Enter) {
            Some(Answer::Choices(f)) => assert_eq!(f, [false, false, true]),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn confirm_takes_y_n_or_the_selected_row() {
        let mut ui = Ui::new(q(Ask::Confirm { default: false }));
        assert!(matches!(ui.key(Key::Enter), Some(Answer::No)), "default no");
        assert!(matches!(ui.key(Key::Char('y')), Some(Answer::Yes)));
        ui.key(Key::Up);
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Yes)));
    }

    #[test]
    fn a_fingerprint_needs_y_not_enter() {
        let mut ui = Ui::new(q(Ask::Fingerprint {
            fingerprint: "AB".into(),
            where_to_look: String::new(),
        }));
        assert!(ui.key(Key::Enter).is_none());
        assert!(matches!(ui.key(Key::Char('y')), Some(Answer::Yes)));
    }

    #[test]
    fn text_starts_with_its_default_and_survives_an_error() {
        let mut ui = Ui::new(q(Ask::Text {
            default: Some("prometheus".into()),
        }));
        ui.key(Key::Backspace);
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Text(t)) if t == "prometheu"));
        // Refused: same question with an error keeps what was typed.
        ui.show(Question {
            error: Some("bad".into()),
            ..q(Ask::Text { default: None })
        });
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Text(t)) if t == "prometheu"));
        // A different question starts empty.
        ui.show(Question {
            title: "other".into(),
            ..q(Ask::Text { default: None })
        });
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Text(t)) if t.is_empty()));
    }

    #[test]
    fn a_secret_is_wiped_from_the_field_once_sent() {
        use secrecy::ExposeSecret;
        let mut ui = Ui::new(q(Ask::Secret));
        for c in "tok".chars() {
            ui.key(Key::Char(c));
        }
        let sent =
            matches!(ui.key(Key::Enter), Some(Answer::Secret(s)) if s.expose_secret() == "tok");
        assert!(sent, "the typed token is sent");
        let cleared =
            matches!(ui.key(Key::Enter), Some(Answer::Secret(s)) if s.expose_secret().is_empty());
        assert!(cleared, "the field is empty after sending");
    }

    #[test]
    fn a_backoff_wait_is_shown_not_silent() {
        assert!(
            backoff_notice(1).is_none(),
            "free attempts wait for nothing"
        );
        let q = backoff_notice(3).expect("the third wrong passphrase waits");
        assert!(q.title.contains("Wrong passphrase"), "{}", q.title);
        assert!(q.body.join(" ").contains("5 s"), "{:?}", q.body);
    }

    #[test]
    fn keys_are_ignored_while_work_runs() {
        let mut ui = Ui::new(q(Ask::Confirm { default: true }));
        ui.wait(waiting("Unlocking…"));
        assert!(ui.busy());
        assert!(ui.key(Key::Enter).is_none());
        assert!(ui.key(Key::Ctrl('q')).is_none());
        ui.show(q(Ask::Confirm { default: true }));
        assert!(matches!(ui.key(Key::Enter), Some(Answer::Yes)));
    }
}
