//! `pocketops setup`: the setup wizard in a terminal, for SSH. The same
//! steps, checks and connection tests as the device screens, with a full
//! keyboard and paste.
//!
//! - Tokens and passphrases are read without echo and are never printed.
//! - The setup lock is taken first, so a second setup (on the device or in
//!   another SSH session) is refused before anything is typed.
//! - End of input leaves without writing anything.

use std::io::{self, BufRead, Write};
use std::path::Path;

use pocketops_core::secrets::{SecretStore, SecretsError};
use pocketops_core::setup::SetupError;
use pocketops_core::setup::draft::serial_devices;
use pocketops_core::setup::persist::{self, ConfigDir};
use pocketops_core::setup::probe;
use pocketops_core::setup::wizard::{Answer, Ask, Effect, Question};
use pocketops_core::unlock::backoff;
use secrecy::{ExposeSecret, SecretString};

use crate::shell::{MAX_STORE, Paths, read_limited, setup_start};

/// Exit code of `pocketops setup` / `pocketops --setup` after leaving
/// without saving (0 means saved).
pub const EXIT_SETUP_QUIT: i32 = 11;

/// Typed commands that work at every question.
const BACK: &str = "/back";
const QUIT: &str = "/quit";

/// Where questions are asked. `None` means end of input.
pub trait Prompter {
    /// Read a line (echoed).
    ///
    /// # Errors
    /// Terminal I/O errors.
    fn line(&mut self, prompt: &str) -> io::Result<Option<String>>;
    /// Read a secret without echo.
    ///
    /// # Errors
    /// Terminal I/O errors.
    fn secret(&mut self, prompt: &str) -> io::Result<Option<SecretString>>;
    /// Print a line.
    fn say(&mut self, text: &str);
}

/// The real terminal: stdin/stdout, secrets through `rpassword` (no echo).
#[derive(Debug, Default)]
pub struct Tty;

impl Prompter for Tty {
    fn line(&mut self, prompt: &str) -> io::Result<Option<String>> {
        print!("{prompt}");
        io::stdout().flush()?;
        let mut s = String::new();
        if io::stdin().lock().read_line(&mut s)? == 0 {
            return Ok(None);
        }
        Ok(Some(s.trim_end_matches(['\n', '\r']).to_owned()))
    }

    fn secret(&mut self, prompt: &str) -> io::Result<Option<SecretString>> {
        match rpassword::prompt_password(prompt) {
            Ok(s) => Ok(Some(SecretString::from(s))),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn say(&mut self, text: &str) {
        println!("{text}");
    }
}

/// How setup ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The config (and store) were saved.
    Saved,
    /// Left without saving.
    Quit,
    /// Left after a save that stopped halfway: the store was written, the
    /// config was not. Running setup again and saving finishes it.
    Incomplete,
}

/// `pocketops setup` asks for tokens without echo, which needs a terminal:
/// over SSH that means an interactive session.
///
/// # Errors
/// What to do instead, when stdin is not a terminal.
pub fn check_terminal(stdin_is_terminal: bool) -> Result<(), String> {
    if stdin_is_terminal {
        Ok(())
    } else {
        Err("needs an interactive terminal: run it in an SSH session with a terminal (ssh -t <device> pocketops setup)".into())
    }
}

const HALFWAY: &str = "The secret store was updated but config.yaml was not: run pocketops setup again and save to finish.";

/// What to say after a save. Restarting only helps when the config was
/// saved where the app on the device reads it (`device_config`, the path
/// with no `--config`); a scratch `--config` is never picked up.
fn saved_message(saved: &Path, device_config: Option<&Path>) -> String {
    match device_config {
        Some(d) if d == saved => {
            "Saved. Now restart pocketops on the device (Ctrl-Q, then open it again).".into()
        }
        Some(d) => format!(
            "Saved to {}. pocketops on the device reads {}, so it won't use this config.",
            saved.display(),
            d.display()
        ),
        None => format!("Saved to {}.", saved.display()),
    }
}

/// Run the wizard until it saves or the user leaves. `device_config` is
/// where the app on the device reads its config (see [`saved_message`]).
///
/// # Errors
/// The setup lock is held elsewhere, or the terminal failed.
pub fn run(
    paths: &Paths,
    device_config: Option<&Path>,
    p: &mut impl Prompter,
) -> Result<Outcome, String> {
    let dir = ConfigDir::from_paths(&paths.config, &paths.store);
    let lock = persist::lock(&dir).map_err(|e| e.to_string())?;
    let mut w = setup_start(paths).with_serial_devices(serial_devices(Path::new("/dev")));
    p.say(&format!(
        "Type {BACK} to go back and {QUIT} to leave. Tokens are not shown as you type or paste."
    ));
    let mut failures = 0u32;
    // A save that wrote the store but not the config, not yet finished.
    let mut halfway = false;
    let left = |p: &mut dyn FnMut(&str), halfway: bool| {
        if halfway {
            p(HALFWAY);
            Outcome::Incomplete
        } else {
            p("Left setup; nothing was saved.");
            Outcome::Quit
        }
    };
    loop {
        let q = w.question();
        let Some(answer) = ask(p, &q).map_err(|e| format!("terminal: {e}"))? else {
            return Ok(left(&mut |t| p.say(t), halfway));
        };
        let mut effects = w.answer(answer);
        while let Some(effect) = effects.pop() {
            effects.extend(match effect {
                Effect::Test { name, cfg, store } => {
                    p.say(&format!("Testing {name}…"));
                    let outcome = probe::test_source(&cfg, &name, &store);
                    w.tested(&name, outcome)
                }
                Effect::Unlock { pass } => {
                    let mut wrong = false;
                    let r = read_limited(&paths.store, MAX_STORE)
                        .map_err(|e| format!("cannot read {}: {e}", paths.store.display()))
                        .and_then(|b| {
                            SecretStore::decrypt(&b, &pass).map_err(|e| {
                                wrong = matches!(e, SecretsError::WrongPassphrase);
                                e.to_string()
                            })
                        });
                    // Only wrong passphrases slow down further attempts.
                    if wrong {
                        failures += 1;
                        let wait = backoff(failures);
                        if !wait.is_zero() {
                            p.say(&format!("Wait {} s before trying again.", wait.as_secs()));
                            std::thread::sleep(wait);
                        }
                    }
                    w.unlocked(r)
                }
                Effect::Save { cfg, store, seal } => {
                    // Over SSH nothing is handed over: the key is dropped.
                    let r = persist::save(&lock, &dir, &cfg, &store, seal.as_ref()).map(|_| ());
                    match &r {
                        Ok(()) => halfway = false,
                        Err(SetupError::Mismatched { .. }) => halfway = true,
                        Err(_) => {}
                    }
                    w.saved(r)
                }
                Effect::Done => {
                    p.say(&saved_message(&paths.config, device_config));
                    return Ok(Outcome::Saved);
                }
                Effect::Quit => return Ok(left(&mut |t| p.say(t), halfway)),
            });
        }
    }
}

/// Show `q` and read one answer. `None` at end of input.
#[allow(clippy::too_many_lines)] // one arm per kind of question reads best as a table
fn ask(p: &mut impl Prompter, q: &Question) -> io::Result<Option<Answer>> {
    p.say("");
    p.say(&q.title);
    for line in &q.body {
        if !line.is_empty() {
            p.say(&format!("  {line}"));
        }
    }
    if let Some(w) = &q.warning {
        p.say(&format!("  ! {w}"));
    }
    if let Some(e) = &q.error {
        p.say(&format!("  ✗ {e}"));
    }
    let command = |s: &str| match s.trim() {
        BACK => Some(Answer::Back),
        QUIT => Some(Answer::Cancel),
        _ => None,
    };
    loop {
        let answer = match &q.kind {
            Ask::Choose { options, default } => {
                for (i, o) in options.iter().enumerate() {
                    let mark = if i == *default { "*" } else { " " };
                    p.say(&format!("  {mark}{}) {o}", i + 1));
                }
                let Some(s) = p.line(&format!("Choose [{}]: ", default + 1))? else {
                    return Ok(None);
                };
                if let Some(c) = command(&s) {
                    return Ok(Some(c));
                }
                let s = s.trim();
                if s.is_empty() {
                    Some(Answer::Choice(*default))
                } else {
                    s.parse::<usize>()
                        .ok()
                        .filter(|n| (1..=options.len()).contains(n))
                        .map(|n| Answer::Choice(n - 1))
                }
            }
            Ask::MultiChoose { options, selected } => {
                for (i, o) in options.iter().enumerate() {
                    let mark = if selected.get(i).copied().unwrap_or(false) {
                        "x"
                    } else {
                        " "
                    };
                    p.say(&format!("  [{mark}] {}) {o}", i + 1));
                }
                let Some(s) =
                    p.line("Numbers separated by commas, Enter for the ones marked, or none: ")?
                else {
                    return Ok(None);
                };
                if let Some(c) = command(&s) {
                    return Ok(Some(c));
                }
                parse_choices(s.trim(), options.len(), selected)
            }
            Ask::Text { default } => {
                let prompt = default
                    .as_ref()
                    .map_or_else(|| "> ".to_owned(), |d| format!("[{d}] > "));
                let Some(s) = p.line(&prompt)? else {
                    return Ok(None);
                };
                command(&s).or(Some(Answer::Text(s)))
            }
            Ask::Secret | Ask::NewPassphrase | Ask::Passphrase => {
                let Some(s) = p.secret("(hidden) > ")? else {
                    return Ok(None);
                };
                command(s.expose_secret()).or(Some(Answer::Secret(s)))
            }
            Ask::Confirm { default } => {
                let hint = if *default { "[Y/n]" } else { "[y/N]" };
                let Some(s) = p.line(&format!("{hint} > "))? else {
                    return Ok(None);
                };
                if let Some(c) = command(&s) {
                    return Ok(Some(c));
                }
                match s.trim().to_ascii_lowercase().as_str() {
                    "" => Some(if *default { Answer::Yes } else { Answer::No }),
                    "y" | "yes" => Some(Answer::Yes),
                    "n" | "no" => Some(Answer::No),
                    _ => None,
                }
            }
            Ask::Fingerprint {
                fingerprint,
                where_to_look,
            } => {
                p.say(&format!("  SHA-256: {fingerprint}"));
                p.say(&format!("  Compare it with: {where_to_look}"));
                let Some(s) = p.line("Type yes if every character matches > ")? else {
                    return Ok(None);
                };
                command(&s).or(Some(if s.trim().eq_ignore_ascii_case("yes") {
                    Answer::Yes
                } else {
                    Answer::No
                }))
            }
            Ask::Review { lines } => {
                for l in lines {
                    p.say(&format!("  {l}"));
                }
                let Some(s) = p.line("Save? [Y/n] > ")? else {
                    return Ok(None);
                };
                if let Some(c) = command(&s) {
                    return Ok(Some(c));
                }
                match s.trim().to_ascii_lowercase().as_str() {
                    "" | "y" | "yes" => Some(Answer::Yes),
                    "n" | "no" => Some(Answer::No),
                    _ => None,
                }
            }
            // Effects run before the next question; nothing to read.
            Ask::Testing { .. } => Some(Answer::Back),
        };
        match answer {
            Some(a) => return Ok(Some(a)),
            None => p.say("  ✗ that isn't one of the choices"),
        }
    }
}

/// `"1,3"` → flags; empty → the pre-selected ones; `none` → nothing.
fn parse_choices(s: &str, n: usize, selected: &[bool]) -> Option<Answer> {
    if s.is_empty() {
        return Some(Answer::Choices(selected.to_vec()));
    }
    if s.eq_ignore_ascii_case("none") {
        return Some(Answer::Choices(vec![false; n]));
    }
    let mut flags = vec![false; n];
    for part in s.split([',', ' ']).filter(|p| !p.is_empty()) {
        let i = part.parse::<usize>().ok().filter(|i| (1..=n).contains(i))?;
        flags[i - 1] = true;
    }
    Some(Answer::Choices(flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_parse_lists_defaults_and_none() {
        let sel = [true, false, true];
        assert!(matches!(parse_choices("", 3, &sel), Some(Answer::Choices(v)) if v == sel));
        assert!(
            matches!(parse_choices("none", 3, &sel), Some(Answer::Choices(v)) if v == [false; 3])
        );
        assert!(
            matches!(parse_choices("2, 3", 3, &sel), Some(Answer::Choices(v)) if v == [false, true, true])
        );
        assert!(parse_choices("4", 3, &sel).is_none());
        assert!(parse_choices("x", 3, &sel).is_none());
    }
}
