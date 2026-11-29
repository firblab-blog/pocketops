//! Runs the two external tools PORTCHECK reads from, `lldpcli` and `ip`.
//!
//! Rules (see SECURITY.md): an absolute program path, arguments passed as a
//! list (never a shell), an empty environment apart from `LC_ALL=C`, stdin
//! closed, stderr discarded (it can echo input and is never shown), output
//! capped and a hard time limit after which the process is killed.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Most output read from one run.
pub const MAX_OUTPUT: usize = 256 * 1024;
/// Time limit for one run.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// Where the tools are installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tools {
    /// `lldpcli` from lldpd.
    pub lldpcli: PathBuf,
    /// `ip` from iproute2.
    pub ip: PathBuf,
}

impl Default for Tools {
    /// Debian / Raspberry Pi OS locations.
    fn default() -> Self {
        Self {
            lldpcli: PathBuf::from("/usr/sbin/lldpcli"),
            ip: PathBuf::from("/usr/bin/ip"),
        }
    }
}

/// Why a run produced no usable output. Never contains the output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolError {
    /// The path isn't absolute (refused before running anything).
    #[error("{0} is not an absolute path")]
    NotAbsolute(String),
    /// Not installed.
    #[error("{0} is not installed")]
    Missing(String),
    /// Couldn't be started (for example no permission).
    #[error("{0} could not be started")]
    Start(String),
    /// Exited with an error (for lldpcli: usually lldpd not running, or no
    /// access to its socket).
    #[error("{tool} failed (exit status {status})")]
    Failed {
        /// Program name.
        tool: String,
        /// Exit code, or -1 when killed by a signal.
        status: i32,
    },
    /// Still running at the time limit; killed.
    #[error("{0} did not finish in time")]
    Timeout(String),
    /// More output than [`MAX_OUTPUT`]; killed.
    #[error("{0} printed more output than expected")]
    TooLarge(String),
}

fn name(program: &Path) -> String {
    program
        .file_name()
        .map_or_else(|| "tool".to_owned(), |n| n.to_string_lossy().into_owned())
}

/// Run `program` with `args`, returning its stdout.
///
/// # Errors
/// Any [`ToolError`].
pub fn run(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    max_output: usize,
) -> Result<Vec<u8>, ToolError> {
    let tool = name(program);
    if !program.is_absolute() {
        return Err(ToolError::NotAbsolute(program.display().to_string()));
    }
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => ToolError::Missing(tool.clone()),
            _ => ToolError::Start(tool.clone()),
        })?;
    let deadline = Instant::now() + timeout;

    // Read on a thread so a silent, hung tool can't block past the deadline.
    let (tx, rx) = mpsc::channel();
    let mut stdout = child.stdout.take();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let ok = stdout.as_mut().is_some_and(|s| {
            s.take(
                u64::try_from(max_output)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            )
            .read_to_end(&mut buf)
            .is_ok()
        });
        let _ = tx.send(ok.then_some(buf));
    });

    let kill = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    let out = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Some(buf)) if buf.len() > max_output => {
            kill(&mut child);
            return Err(ToolError::TooLarge(tool));
        }
        Ok(Some(buf)) => buf,
        Ok(None) => {
            kill(&mut child);
            return Err(ToolError::Start(tool));
        }
        Err(_) => {
            kill(&mut child);
            return Err(ToolError::Timeout(tool));
        }
    };
    // Output is complete (stdout closed); give the process the rest of the
    // time to exit.
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(out),
            Ok(Some(status)) => {
                return Err(ToolError::Failed {
                    tool,
                    status: status.code().unwrap_or(-1),
                });
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                kill(&mut child);
                return Err(ToolError::Timeout(tool));
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const SH: &str = "/bin/sh";

    fn sh(script: &str, timeout_ms: u64, max: usize) -> Result<Vec<u8>, ToolError> {
        run(
            Path::new(SH),
            &["-c", script],
            Duration::from_millis(timeout_ms),
            max,
        )
    }

    #[test]
    fn output_and_exit_status() {
        assert_eq!(sh("printf ok", 5000, 16).unwrap(), b"ok");
        assert_eq!(
            sh("printf partial; exit 3", 5000, 16),
            Err(ToolError::Failed {
                tool: "sh".into(),
                status: 3
            })
        );
    }

    #[test]
    fn environment_is_empty_apart_from_the_locale() {
        let env = sh("env", 5000, 4096).unwrap();
        let env = String::from_utf8(env).unwrap();
        let vars: Vec<&str> = env
            .lines()
            .filter(|l| !l.starts_with("PWD=") && !l.starts_with("SHLVL=") && !l.starts_with("_="))
            .collect();
        assert_eq!(vars, ["LC_ALL=C"]);
    }

    #[test]
    fn hung_silent_and_flooding_tools_are_killed() {
        let t = Instant::now();
        assert_eq!(
            sh("sleep 10", 200, 16),
            Err(ToolError::Timeout("sh".into()))
        );
        // Output closed early but the process keeps running.
        assert_eq!(
            sh("exec >&-; sleep 10", 200, 16),
            Err(ToolError::Timeout("sh".into()))
        );
        assert_eq!(
            sh("while :; do echo yyyyyyyy; done", 5000, 1024),
            Err(ToolError::TooLarge("sh".into()))
        );
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    }

    #[test]
    fn missing_and_relative_programs() {
        assert_eq!(
            run(Path::new("/nonexistent/lldpcli"), &[], TIMEOUT, 16),
            Err(ToolError::Missing("lldpcli".into()))
        );
        assert_eq!(
            run(Path::new("lldpcli"), &[], TIMEOUT, 16),
            Err(ToolError::NotAbsolute("lldpcli".into()))
        );
    }
}
