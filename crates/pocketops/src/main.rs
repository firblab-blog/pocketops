//! `pocketops`: run on the CardputerZero (see `docs/device-cardputer-zero.md`).
//! Normally started by the launcher entry as a sandboxed user unit (M10.3).
//! `pocketops setup` runs the setup wizard in a terminal (over SSH);
//! `pocketops --setup` runs it on the device's screen.
//!
//! Exit codes:
//! - normal run: 0 quit; 10 open setup (HOME's `s`, or a config that
//!   can't run); 13 Tab on the unlock screen (setup opens on "Forgot your
//!   passphrase?", `--setup --forgot`); 1 an error.
//! - `--setup`: 0 saved; 11 left without saving and the config still runs;
//!   12 nothing to run (left with no runnable config, refused, or a save that
//!   stopped halfway). The launch script runs the normal app after 0 and 11
//!   and goes back to the launcher after anything else.
//! - `setup` over SSH: 0 saved; 11 left; 1 an error or a half-finished save.
//! - 2 usage.

#[cfg(unix)]
fn main() {
    use pocketops::setup_cli::{self, Tty};
    use pocketops::shell::{self, Mode, Paths};

    let (mode, rest) = shell::mode(std::env::args().skip(1).collect());
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from);
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    // Where the app on the device reads its config: no arguments.
    let device = Paths::from_args(Vec::new(), xdg.clone(), home.clone()).ok();
    let paths = match Paths::from_args(rest, xdg, home) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pocketops: {e}");
            std::process::exit(2);
        }
    };
    match mode {
        Mode::Setup => setup_exit(
            setup_cli::check_terminal(std::io::IsTerminal::is_terminal(&std::io::stdin()))
                .and_then(|()| {
                    setup_cli::run(
                        &paths,
                        device.as_ref().map(|d| d.config.as_path()),
                        &mut Tty,
                    )
                }),
        ),
        Mode::DeviceSetup => device_setup(&paths, false),
        Mode::DeviceForgot => device_setup(&paths, true),
        Mode::Run => run(&paths),
    }
}

#[cfg(unix)]
fn setup_exit(r: Result<pocketops::setup_cli::Outcome, String>) {
    use pocketops::setup_cli::{EXIT_SETUP_QUIT, Outcome};
    match r {
        Ok(Outcome::Saved) => {}
        Ok(Outcome::Quit) => std::process::exit(EXIT_SETUP_QUIT),
        Ok(Outcome::Incomplete) => std::process::exit(1),
        Err(e) => {
            eprintln!("pocketops setup: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "linux")]
fn run(paths: &pocketops::shell::Paths) {
    use pocketops::shell::{EXIT_FORGOT, EXIT_OPEN_SETUP, Exit};
    match pocketops::shell::run(paths) {
        Ok(Exit::Quit) => {}
        Ok(Exit::OpenSetup) => std::process::exit(EXIT_OPEN_SETUP),
        Ok(Exit::Forgot) => std::process::exit(EXIT_FORGOT),
        Err(e) => {
            eprintln!("pocketops: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "linux")]
fn device_setup(paths: &pocketops::shell::Paths, forgot: bool) {
    let r = pocketops::shell::run_setup(paths, forgot);
    if let Err(e) = &r {
        eprintln!("pocketops --setup: {e}");
    }
    std::process::exit(pocketops::shell::setup_exit_code(&r, paths));
}

#[cfg(all(unix, not(target_os = "linux")))]
fn run(_: &pocketops::shell::Paths) {
    eprintln!(
        "pocketops runs on the device (Linux); here, use `pocketops setup` or the render example"
    );
    std::process::exit(2);
}

#[cfg(all(unix, not(target_os = "linux")))]
fn device_setup(_: &pocketops::shell::Paths, _: bool) {
    eprintln!("`pocketops --setup` runs on the device (Linux); here, use `pocketops setup`");
    std::process::exit(2);
}

#[cfg(not(unix))]
fn main() {
    eprintln!("pocketops runs on the device (Linux)");
    std::process::exit(2);
}
