//! The device shell: runs the [`App`] on the CardputerZero. It owns
//! everything the app deliberately doesn't: the unlocked secret store, the
//! refresh workers, the serial port, the framebuffer and the grabbed
//! keyboard. Every thread sends [`Msg`]s to one main loop.
//!
//! - Keyboard thread: grabbed reads, translated into keys (Linux).
//! - One refresh worker per source: reads on its timer, `r` wakes it, lock
//!   stops it. Stopped workers are joined off the main loop, and the store
//!   is dropped (and wiped) only after the last one finishes.
//! - Unlock and PORTCHECK run on short-lived threads (both take seconds).
//! - CONSOLE: a reader thread forwards received bytes; the main thread
//!   writes typed keys.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use pocketops_core::config::Config;
use pocketops_core::console::serial::Port;
use pocketops_core::portcheck::expected::Expected;
use pocketops_core::portcheck::observe;
use pocketops_core::portcheck::tools::Tools;
use pocketops_core::portcheck::verdict::{self, Report};
use pocketops_core::secrets::{SecretStore, SecretsError, StoreKey};
use secrecy::SecretString;

use pocketops_fb::frame::Frame;

use crate::app::{App, Command, Event, UnlockResult};
use crate::backlight::{Backlight, ScreenPower};
use crate::handoff::Handoff;
#[cfg(target_os = "linux")]
use crate::handoff::SessionKeyring;
use crate::sources;

/// Largest secret store read.
pub(crate) const MAX_STORE: u64 = 1024 * 1024;
/// Largest config file read.
const MAX_CONFIG: u64 = 256 * 1024;
/// Exit code of the normal run asking the launch script to start setup
/// (`pocketops --setup` in its own unit): HOME's `s` key, or a config that
/// can't run.
pub const EXIT_OPEN_SETUP: i32 = 10;
/// Exit code of `pocketops --setup` when the normal run can't start either
/// (no runnable config, setup refused, or a save that stopped halfway): the
/// launch script goes back to the launcher instead of starting the normal
/// run, which would only open setup again.
pub const EXIT_NOTHING_TO_RUN: i32 = 12;
/// Exit code of the normal run for Tab on the unlock screen: the launch
/// script starts `pocketops --setup --forgot`, which opens on "Forgot your
/// passphrase?" instead of asking for it.
pub const EXIT_FORGOT: i32 = 13;

/// The exit code for how `pocketops --setup` ended. The launch script
/// starts the normal run after 0 (saved) and 11 (left, and the old config
/// still runs); after anything else it goes back to the launcher, so the
/// device never loops between the app and setup.
#[must_use]
pub fn setup_exit_code(r: &Result<crate::setup_cli::Outcome, String>, paths: &Paths) -> i32 {
    use crate::setup_cli::{EXIT_SETUP_QUIT, Outcome};
    match r {
        Ok(Outcome::Saved) => 0,
        Ok(Outcome::Quit) if matches!(startup(paths), Startup::Run(_)) => EXIT_SETUP_QUIT,
        Ok(_) | Err(_) => EXIT_NOTHING_TO_RUN,
    }
}
/// How often the app is ticked (ages, staleness, the clock).
const TICK: Duration = Duration::from_secs(1);

/// A message to the main loop.
#[derive(Debug)]
pub enum Msg {
    /// An event for the app.
    App(Event),
    /// An unlock attempt finished: the store, or why not; and the key
    /// whenever the store opened (handed to setup if the app opens it).
    Unlocked(Result<SecretStore, UnlockResult>, Option<StoreKey>),
    /// Something the app can't run without failed (the keyboard).
    Fatal(String),
}

/// Where the config and the secret store are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// `config.yaml`.
    pub config: PathBuf,
    /// `secrets.store`.
    pub store: PathBuf,
}

impl Paths {
    /// From the arguments (`--config PATH`, `--store PATH`), defaulting to
    /// `$XDG_CONFIG_HOME/pocketops/` or `$HOME/.config/pocketops/`.
    ///
    /// # Errors
    /// A usage message for unknown or incomplete arguments, or when no
    /// default directory can be found.
    pub fn from_args<I: IntoIterator<Item = String>>(
        args: I,
        xdg_config_home: Option<PathBuf>,
        home: Option<PathBuf>,
    ) -> Result<Self, String> {
        let base = xdg_config_home
            .filter(|p| p.is_absolute())
            .or_else(|| home.map(|h| h.join(".config")))
            .map(|d| d.join("pocketops"));
        let (mut config, mut store) = (None, None);
        let mut args = args.into_iter();
        while let Some(a) = args.next() {
            let slot = match a.as_str() {
                "--config" => &mut config,
                "--store" => &mut store,
                _ => return Err(format!("unknown argument `{a}`\n{USAGE}")),
            };
            *slot = Some(PathBuf::from(
                args.next()
                    .ok_or_else(|| format!("`{a}` needs a path\n{USAGE}"))?,
            ));
        }
        let default = |name: &str| base.as_ref().map(|b| b.join(name));
        Ok(Self {
            config: config
                .or_else(|| default("config.yaml"))
                .ok_or_else(|| format!("no HOME: pass --config\n{USAGE}"))?,
            store: store
                .or_else(|| default("secrets.store"))
                .ok_or_else(|| format!("no HOME: pass --store\n{USAGE}"))?,
        })
    }
}

/// Usage text.
pub const USAGE: &str = "usage: pocketops [setup | --setup] [--config PATH] [--store PATH]";

/// What the binary was asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Run on the device (Linux).
    Run,
    /// `pocketops setup`: the wizard in this terminal (for SSH).
    Setup,
    /// `pocketops --setup`: the wizard on the device's screen (started by
    /// the launch script in the setup unit).
    DeviceSetup,
    /// `pocketops --setup --forgot`: the same, opening on "Forgot your
    /// passphrase?" (after [`EXIT_FORGOT`]).
    DeviceForgot,
}

/// Split off a leading `setup` subcommand or `--setup` flag; the rest are
/// path options.
#[must_use]
pub fn mode(mut args: Vec<String>) -> (Mode, Vec<String>) {
    let mode = match args.first().map(String::as_str) {
        Some("setup") => Mode::Setup,
        Some("--setup") if args.get(1).map(String::as_str) == Some("--forgot") => {
            args.remove(0);
            Mode::DeviceForgot
        }
        Some("--setup") => Mode::DeviceSetup,
        _ => return (Mode::Run, args),
    };
    args.remove(0);
    (mode, args)
}

/// Read at most `max` bytes of `path`.
///
/// # Errors
/// I/O errors, or "file is too large".
pub fn read_limited(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(std::io::Error::other("file is too large"));
    }
    Ok(bytes)
}

/// What is on disk, before anything is unlocked.
enum OnDisk {
    Missing,
    Unreadable(String),
    Invalid(String),
    NoStore,
    Valid { cfg: Box<Config>, text: String },
}

fn on_disk(paths: &Paths) -> OnDisk {
    let text = match read_limited(&paths.config, MAX_CONFIG) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return OnDisk::Missing,
        Err(e) => {
            return OnDisk::Unreadable(format!("cannot read {}: {e}", paths.config.display()));
        }
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
    };
    match Config::from_yaml(&text) {
        // `unlock: pin` needs the store even without secrets: it is what
        // the passphrase opens.
        Ok(cfg)
            if (cfg.secret_names().next().is_some()
                || cfg.unlock == pocketops_core::config::Unlock::Pin)
                && !paths.store.exists() =>
        {
            OnDisk::NoStore
        }
        Ok(cfg) => OnDisk::Valid {
            cfg: Box::new(cfg),
            text,
        },
        Err(e) => OnDisk::Invalid(e.to_string()),
    }
}

fn no_store(paths: &Paths) -> String {
    format!(
        "the secret store {} is missing; start over to enter the tokens again",
        paths.store.display()
    )
}

/// How the normal run starts.
#[derive(Debug)]
pub enum Startup {
    /// The config is valid (the store, if needed, exists): run it.
    Run(Box<Config>),
    /// Nothing to run: no config, one that doesn't parse or validate, or a
    /// missing store. The reason is for the log; setup shows it again.
    OpenSetup(String),
}

/// Decide whether the normal run can start. A store that lacks secrets is
/// only found after unlocking ([`UnlockResult::Missing`]).
#[must_use]
pub fn startup(paths: &Paths) -> Startup {
    match on_disk(paths) {
        OnDisk::Missing => Startup::OpenSetup(format!("no config at {}", paths.config.display())),
        OnDisk::Unreadable(e) | OnDisk::Invalid(e) => Startup::OpenSetup(e),
        OnDisk::NoStore => Startup::OpenSetup(no_store(paths)),
        OnDisk::Valid { cfg, .. } => Startup::Run(cfg),
    }
}

/// The wizard to start with, from what is on disk: no config → a fresh
/// setup; a config that can't run → its reason with start over or quit; a
/// valid one → the edit menu after the passphrase, which asks first for any
/// secrets the store lacks (the repair).
#[must_use]
pub fn setup_start(paths: &Paths) -> pocketops_core::setup::wizard::Wizard {
    use pocketops_core::setup::persist::is_managed;
    use pocketops_core::setup::wizard::Wizard;
    match on_disk(paths) {
        OnDisk::Missing => Wizard::fresh(),
        OnDisk::Unreadable(e) | OnDisk::Invalid(e) => Wizard::broken(e, None),
        OnDisk::NoStore => Wizard::broken(no_store(paths), None),
        OnDisk::Valid { cfg, text } => Wizard::edit(*cfg, is_managed(&text)),
    }
}

/// [`setup_start`] for a forgotten passphrase: a valid config with a store
/// opens on "Forgot your passphrase?"; anything else starts as usual.
#[must_use]
pub fn setup_start_forgot(paths: &Paths) -> pocketops_core::setup::wizard::Wizard {
    use pocketops_core::setup::persist::is_managed;
    use pocketops_core::setup::wizard::Wizard;
    match on_disk(paths) {
        OnDisk::Valid { cfg, text } => Wizard::forgot(*cfg, is_managed(&text)),
        _ => setup_start(paths),
    }
}

/// Decrypt the store at `path` and check it has every secret `cfg` names.
/// Maps every failure to what the unlock screen shows. The key comes back
/// whenever the store opened (also with secrets missing), to hand to setup.
///
/// # Errors
/// [`UnlockResult::Wrong`] for a wrong passphrase,
/// [`UnlockResult::Missing`] for secrets the store lacks, otherwise
/// [`UnlockResult::Error`] with a safe reason.
pub fn unlock(
    path: &Path,
    pass: &SecretString,
    cfg: &Config,
) -> (Result<SecretStore, UnlockResult>, Option<StoreKey>) {
    let bytes = match read_store(path) {
        Ok(b) => b,
        Err(e) => return (Err(e), None),
    };
    match SecretStore::decrypt_keyed(&bytes, pass) {
        Ok((store, key)) => (complete(store, cfg), Some(key)),
        Err(SecretsError::WrongPassphrase) => (Err(UnlockResult::Wrong), None),
        Err(other) => (Err(UnlockResult::Error(other.to_string())), None),
    }
}

/// The store at `path` opened with a key handed over by setup, if it opens
/// and has every secret `cfg` names; otherwise the PIN is asked as usual.
fn unlock_with_key(path: &Path, key: &StoreKey, cfg: &Config) -> Option<SecretStore> {
    let bytes = read_store(path).ok()?;
    let store = SecretStore::decrypt_with_key(&bytes, key).ok()?;
    complete(store, cfg).ok()
}

fn read_store(path: &Path) -> Result<Vec<u8>, UnlockResult> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_STORE + 1).read_to_end(&mut bytes))
        .map_err(|e| UnlockResult::Error(format!("cannot read {}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_STORE {
        return Err(UnlockResult::Error("the secret store is too large".into()));
    }
    Ok(bytes)
}

/// `store` if it has every secret `cfg` names.
fn complete(store: SecretStore, cfg: &Config) -> Result<SecretStore, UnlockResult> {
    let missing = store.missing(cfg);
    if missing.is_empty() {
        Ok(store)
    } else {
        Err(UnlockResult::Missing(
            missing.into_iter().map(str::to_owned).collect(),
        ))
    }
}

/// Run one port check: observe the configured interface, compare with the
/// expected map (read fresh each time), and report an unusable map as a
/// `MAP` line.
#[must_use]
pub fn portcheck(cfg: &Config, tools: &Tools) -> Report {
    let pc = cfg.portcheck.as_ref();
    let iface = pc.map_or("eth0", |p| p.interface.as_str());
    let (map, problem) = match pc.and_then(|p| p.expected.as_deref()) {
        None => (None, None),
        Some(path) => match Expected::from_path(path) {
            Ok(m) => (Some(m), None),
            Err(e) => (None, Some(e.to_string())),
        },
    };
    let obs = observe::observe(tools, iface, map.as_ref());
    let report = verdict::evaluate(&obs, map.as_ref());
    match problem {
        Some(p) => report.with_map_problem(p),
        None => report,
    }
}

enum Ctl {
    Refresh,
    Stop,
}

/// The refresh workers and the store they read with.
struct Workers {
    controls: Vec<Sender<Ctl>>,
    handles: Vec<JoinHandle<()>>,
    store: Arc<SecretStore>,
}

impl Workers {
    fn start(cfg: &Arc<Config>, store: Arc<SecretStore>, tx: &Sender<Msg>) -> Self {
        let mut controls = Vec::new();
        let mut handles = Vec::new();
        for name in sources::polled(cfg) {
            let (ctl_tx, ctl_rx) = mpsc::channel();
            let (every, _) = cfg.refresh.for_source(&name);
            let (cfg, store, tx) = (Arc::clone(cfg), Arc::clone(&store), tx.clone());
            handles.push(std::thread::spawn(move || {
                loop {
                    let Some(update) = sources::fetch(&cfg, &name, &store) else {
                        return;
                    };
                    let event = Event::Update {
                        source: name.clone(),
                        at: Instant::now(),
                        update,
                    };
                    if tx.send(Msg::App(event)).is_err() {
                        return;
                    }
                    match ctl_rx.recv_timeout(every) {
                        Ok(Ctl::Refresh) | Err(RecvTimeoutError::Timeout) => {}
                        Ok(Ctl::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
            }));
            controls.push(ctl_tx);
        }
        Self {
            controls,
            handles,
            store,
        }
    }

    fn refresh(&self) {
        for c in &self.controls {
            let _ = c.send(Ctl::Refresh);
        }
    }

    /// Stop every worker. Joining waits for reads in flight (bounded by the
    /// network timeouts), so it happens on its own thread; the store is
    /// dropped, and wiped, once the last worker is done with it.
    fn stop(self) {
        for c in &self.controls {
            let _ = c.send(Ctl::Stop);
        }
        let Self { handles, store, .. } = self;
        std::thread::spawn(move || {
            for h in handles {
                let _ = h.join();
            }
            drop(store);
        });
    }
}

/// An open CONSOLE session: the port for writing, a reader thread for
/// receiving.
struct Console {
    port: Port,
    stop: Arc<AtomicBool>,
}

impl Console {
    fn open(cfg: &Config, tx: &Sender<Msg>) -> Result<Self, String> {
        let c = cfg.console.as_ref().ok_or("no console configured")?;
        let port = Port::open(&c.device, c.baud).map_err(|e| e.to_string())?;
        let reader = port.try_clone().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, tx) = (Arc::clone(&stop), tx.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // Reads return at least every 100 ms, so `stop` is seen quickly.
            while !flag.load(Ordering::Relaxed) {
                match reader.read(&mut buf) {
                    Ok(0) => {}
                    Ok(n) => {
                        if tx
                            .send(Msg::App(Event::ConsoleBytes(buf[..n].to_vec())))
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Msg::App(Event::ConsoleClosed(e.to_string())));
                        return;
                    }
                }
            }
        });
        Ok(Self { port, stop })
    }

    fn close(self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Everything the shell holds between commands.
struct Shell<'h> {
    cfg: Arc<Config>,
    /// Where a store key waits for setup or comes from it (U5).
    handoff: &'h dyn Handoff,
    /// The screen's backlight (off when idle).
    backlight: &'h dyn Backlight,
    /// The key that opened the store, handed to setup if the app opens it.
    key: Option<StoreKey>,
    store_path: PathBuf,
    tx: Sender<Msg>,
    store: Option<Arc<SecretStore>>,
    workers: Option<Workers>,
    console: Option<Console>,
}

/// Whether to keep running after a command.
enum Next {
    Continue,
    Quit,
    OpenSetup,
    Forgot,
}

/// How the normal run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Ctrl-Q.
    Quit,
    /// Setup was asked for ([`EXIT_OPEN_SETUP`]).
    OpenSetup,
    /// Tab on the unlock screen ([`EXIT_FORGOT`]).
    Forgot,
}

impl Shell<'_> {
    fn send(&self, event: Event) {
        let _ = self.tx.send(Msg::App(event));
    }

    fn close_console(&mut self) {
        if let Some(c) = self.console.take() {
            c.close();
        }
    }

    fn stop_all(&mut self) {
        if let Some(w) = self.workers.take() {
            w.stop();
        }
        self.store = None;
        self.key = None;
        self.close_console();
    }

    fn run(&mut self, command: Command) -> Next {
        match command {
            Command::Unlock(pass) => {
                let (cfg, path, tx) = (
                    Arc::clone(&self.cfg),
                    self.store_path.clone(),
                    self.tx.clone(),
                );
                std::thread::spawn(move || {
                    let (result, key) = unlock(&path, &pass, &cfg);
                    drop(pass);
                    let _ = tx.send(Msg::Unlocked(result, key));
                });
            }
            Command::StartWorkers => {
                let store = self
                    .store
                    .clone()
                    .unwrap_or_else(|| Arc::new(SecretStore::new()));
                if let Some(old) = self
                    .workers
                    .replace(Workers::start(&self.cfg, store, &self.tx))
                {
                    old.stop();
                }
            }
            Command::Lock => self.stop_all(),
            Command::Backlight(on) => self.backlight.set(on),
            Command::RefreshNow => {
                if let Some(w) = &self.workers {
                    w.refresh();
                }
            }
            Command::RunPortcheck => {
                let (cfg, tx) = (Arc::clone(&self.cfg), self.tx.clone());
                std::thread::spawn(move || {
                    let report = portcheck(&cfg, &Tools::default());
                    let _ = tx.send(Msg::App(Event::Portcheck(report)));
                });
            }
            Command::OpenConsole => {
                self.close_console();
                match Console::open(&self.cfg, &self.tx) {
                    Ok(c) => {
                        self.console = Some(c);
                        self.send(Event::ConsoleOpened);
                    }
                    Err(e) => self.send(Event::ConsoleClosed(e)),
                }
            }
            Command::ConsoleWrite(bytes) => self.console_io(|p| p.write_all(&bytes)),
            Command::ConsoleBreak => self.console_io(Port::send_break),
            Command::Quit => {
                self.stop_all();
                return Next::Quit;
            }
            Command::OpenSetup => {
                // Setup opens the store with this key instead of asking
                // for the PIN again.
                if let Some(key) = self.key.take() {
                    self.handoff.give(&key);
                }
                self.stop_all();
                return Next::OpenSetup;
            }
            Command::Forgot => {
                self.stop_all();
                return Next::Forgot;
            }
        }
        Next::Continue
    }

    fn console_io(
        &mut self,
        f: impl FnOnce(&Port) -> Result<(), pocketops_core::console::serial::SerialError>,
    ) {
        let result = match &self.console {
            Some(c) => f(&c.port),
            None => return,
        };
        if let Err(e) = result {
            self.close_console();
            self.send(Event::ConsoleClosed(e.to_string()));
        }
    }
}

/// The header clock: local time, `HH:MM`.
#[must_use]
pub fn clock() -> String {
    jiff::ZonedDateTime::now().strftime("%H:%M").to_string()
}

fn wall() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Restores the backlight when dropped.
struct RestoreBacklight<'a>(&'a dyn Backlight);

impl Drop for RestoreBacklight<'_> {
    fn drop(&mut self) {
        self.0.restore();
    }
}

/// The main loop: feed `rx` into the app, run its commands, draw changed
/// frames with `show`, until the user quits. Portable: the device's `run`
/// passes the framebuffer, tests pass a recorder.
///
/// # Errors
/// A [`Msg::Fatal`] reason, or `show`'s error.
pub fn event_loop(
    cfg: Config,
    store_path: PathBuf,
    handoff: &dyn Handoff,
    power: ScreenPower<'_>,
    tx: Sender<Msg>,
    rx: &mpsc::Receiver<Msg>,
    mut show: impl FnMut(&Frame) -> std::io::Result<()>,
) -> Result<Exit, String> {
    // Whatever ends the loop (quit, setup, an error, a panic), the
    // launcher gets its screen back lit.
    let _restore = RestoreBacklight(power.backlight);
    let cfg = Arc::new(cfg);
    let (mut app, mut first) = App::new((*cfg).clone(), Instant::now());
    app.set_screen_off_after(power.off_after);
    let mut shell = Shell {
        cfg,
        handoff,
        backlight: power.backlight,
        key: None,
        store_path,
        tx,
        store: None,
        workers: None,
        console: None,
    };
    // Coming back from setup: its key opens the store without the PIN.
    // Taken whether or not it is needed: a key is used once.
    if let Some(key) = handoff.take()
        && shell.cfg.unlock == pocketops_core::config::Unlock::Pin
        && let Some(store) = unlock_with_key(&shell.store_path, &key, &shell.cfg)
    {
        eprintln!("pocketops: unlocked with the key setup handed over");
        shell.store = Some(Arc::new(store));
        shell.key = Some(key);
        first.extend(app.resume());
    }
    for c in first {
        shell.run(c);
    }
    let mut frame = Frame::new();
    // The last frame pushed to the screen. Each push is a full transfer to
    // the SPI display, so a redraw that comes out identical (most ticks: the
    // clock shows minutes) is not pushed. Fewer transfers, but not a battery
    // fix: measured, the battery cost is the backlight (see `backlight`).
    let mut shown: Option<Frame> = None;
    let mut next_tick = Instant::now() + TICK;
    loop {
        let now = Instant::now();
        let commands = match rx.recv_timeout(next_tick.saturating_duration_since(now)) {
            Ok(Msg::App(event)) => app.on(event, now),
            Ok(Msg::Unlocked(Ok(store), key)) => {
                shell.store = Some(Arc::new(store));
                shell.key = key;
                app.on(Event::Unlocked(UnlockResult::Ok), now)
            }
            Ok(Msg::Unlocked(Err(result), key)) => {
                // Secrets missing: the key goes to setup with the repair.
                shell.key = key;
                app.on(Event::Unlocked(result), now)
            }
            Ok(Msg::Fatal(e)) => {
                shell.stop_all();
                return Err(e);
            }
            Err(RecvTimeoutError::Timeout) => {
                next_tick = now + TICK;
                app.on(Event::Tick, now)
            }
            Err(RecvTimeoutError::Disconnected) => return Err("internal channel closed".into()),
        };
        for c in commands {
            let exit = match shell.run(c) {
                Next::Continue => continue,
                Next::Quit => Exit::Quit,
                Next::OpenSetup => Exit::OpenSetup,
                Next::Forgot => Exit::Forgot,
            };
            // Leave a blank screen for the launcher to redraw.
            let _ = show(&Frame::new());
            return Ok(exit);
        }
        if app.take_dirty() {
            let Ok(()) = app.draw(&mut frame, Instant::now(), wall(), &clock());
            if shown.as_ref() != Some(&frame) {
                show(&frame).map_err(|e| format!("framebuffer: {e}"))?;
                match &mut shown {
                    Some(s) => s.clone_from(&frame),
                    None => shown = Some(frame.clone()),
                }
            }
        }
    }
}

/// Open the framebuffer and the grabbed keyboard; a thread sends every key
/// as `key(k)`, and a keyboard failure as `fatal(reason)`.
///
/// # Errors
/// The framebuffer or the keyboard (including its exclusive grab).
#[cfg(target_os = "linux")]
pub fn open_device<M: Send + 'static>(
    tx: Sender<M>,
    key: fn(pocketops_core::console::keys::Key) -> M,
    fatal: fn(String) -> M,
) -> Result<pocketops_fb::device::Framebuffer, String> {
    use pocketops_fb::device::{FRAMEBUFFER, Framebuffer, KEYBOARD, Keyboard};
    use pocketops_fb::input::Translator;

    let fb = Framebuffer::open(Path::new(FRAMEBUFFER)).map_err(|e| e.to_string())?;
    // Fails rather than run without the exclusive grab.
    let mut keyboard = Keyboard::open(Path::new(KEYBOARD)).map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let mut t = Translator::default();
        loop {
            match keyboard.read() {
                Ok(events) => {
                    for (code, value) in events {
                        if let Some(k) = t.on(code, value)
                            && tx.send(key(k)).is_err()
                        {
                            return;
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(fatal(format!("keyboard: {e}")));
                    return;
                }
            }
        }
    });
    Ok(fb)
}

/// Run pocketops on the device until the user quits or asks for setup. A
/// config that can't run asks for setup at once.
///
/// # Errors
/// A message for anything that stops it from starting or running: the
/// framebuffer, the keyboard (including its exclusive grab).
#[cfg(target_os = "linux")]
pub fn run(paths: &Paths) -> Result<Exit, String> {
    let cfg = match startup(paths) {
        Startup::Run(cfg) => cfg,
        Startup::OpenSetup(why) => {
            eprintln!("pocketops: {why}; opening setup");
            return Ok(Exit::OpenSetup);
        }
    };
    let (tx, rx) = mpsc::channel();
    let fb = open_device(tx.clone(), |k| Msg::App(Event::Key(k)), Msg::Fatal)?;
    let launcher = std::env::var_os("HOME")
        .and_then(|h| crate::backlight::read_launcher_setting(Path::new(&h)));
    let sysfs = crate::backlight::Sysfs::open(Path::new(crate::backlight::DEVICE_BACKLIGHT));
    // Without a backlight to turn off, the screen stays lit, so no key
    // should be swallowed as a "wake": the timeout is never.
    let off_after = sysfs
        .as_ref()
        .and(pocketops_core::idle::screen_off_after(launcher.as_deref()));
    match (sysfs.is_some(), off_after) {
        (false, _) => eprintln!("pocketops: no backlight found; the screen stays on"),
        (true, Some(d)) => eprintln!("pocketops: screen off after {}s", d.as_secs()),
        (true, None) => eprintln!("pocketops: screen never turns off"),
    }
    let backlight: &dyn Backlight = match &sysfs {
        Some(b) => b,
        None => &crate::backlight::NoBacklight,
    };
    event_loop(
        *cfg,
        paths.store.clone(),
        &SessionKeyring,
        ScreenPower {
            backlight,
            off_after,
        },
        tx,
        &rx,
        |f| fb.show(f),
    )
}

/// Run the setup wizard on the device until it saves or the user leaves.
///
/// # Errors
/// The setup lock is held elsewhere, or the framebuffer or keyboard failed.
#[cfg(target_os = "linux")]
pub fn run_setup(paths: &Paths, forgot: bool) -> Result<crate::setup_cli::Outcome, String> {
    use crate::setup_device::{SetupMsg, setup_loop};
    let w = if forgot {
        setup_start_forgot(paths)
    } else {
        setup_start(paths)
    };
    let (tx, rx) = mpsc::channel();
    let fb = open_device(tx.clone(), SetupMsg::Key, SetupMsg::Fatal)?;
    setup_loop(paths, w, &SessionKeyring, &tx, &rx, |f, _| fb.show(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backlight::NoBacklight;
    use crate::handoff::NoHandoff;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn setup_is_a_leading_subcommand() {
        assert_eq!(
            mode(s(&["setup", "--config", "/c"])),
            (Mode::Setup, s(&["--config", "/c"]))
        );
        assert_eq!(
            mode(s(&["--config", "/c"])),
            (Mode::Run, s(&["--config", "/c"]))
        );
        assert_eq!(mode(s(&[])), (Mode::Run, s(&[])));
        // Only first: a path called "setup" is still a path.
        assert_eq!(mode(s(&["--config", "setup"])).0, Mode::Run);
    }

    #[test]
    fn paths_default_to_the_config_dir_and_take_overrides() {
        let p = Paths::from_args(s(&[]), None, Some("/home/u".into())).unwrap();
        assert_eq!(
            p.config,
            PathBuf::from("/home/u/.config/pocketops/config.yaml")
        );
        assert_eq!(
            p.store,
            PathBuf::from("/home/u/.config/pocketops/secrets.store")
        );
        let p = Paths::from_args(s(&[]), Some("/x".into()), Some("/home/u".into())).unwrap();
        assert_eq!(p.config, PathBuf::from("/x/pocketops/config.yaml"));
        // A relative XDG_CONFIG_HOME is ignored, as the spec says.
        let p = Paths::from_args(s(&[]), Some("rel".into()), Some("/home/u".into())).unwrap();
        assert_eq!(
            p.store,
            PathBuf::from("/home/u/.config/pocketops/secrets.store")
        );
        let p = Paths::from_args(s(&["--config", "/c.yaml"]), None, None);
        assert!(
            p.unwrap_err().contains("--store"),
            "no HOME and no store path"
        );
        let p = Paths::from_args(s(&["--config", "/c", "--store", "/s"]), None, None).unwrap();
        assert_eq!((p.config, p.store), ("/c".into(), "/s".into()));
        assert!(
            Paths::from_args(s(&["--nope"]), None, None)
                .unwrap_err()
                .contains("unknown")
        );
        assert!(
            Paths::from_args(s(&["--config"]), None, None)
                .unwrap_err()
                .contains("needs a path")
        );
    }

    #[test]
    fn unlock_maps_failures_to_what_the_screen_shows() {
        let cfg =
            Config::from_yaml(include_str!("../../../examples/config/full-stack.yaml")).unwrap();
        let pass = SecretString::from("pin".to_owned());
        let (missing, _) = unlock(Path::new("/nonexistent/secrets.store"), &pass, &cfg);
        assert!(matches!(missing, Err(UnlockResult::Error(e)) if e.contains("cannot read")));
        let junk = std::env::temp_dir().join(format!("pocketops-junk-{}", std::process::id()));
        std::fs::write(&junk, b"not a store").unwrap();
        let (corrupt, _) = unlock(&junk, &pass, &cfg);
        assert!(
            matches!(corrupt, Err(UnlockResult::Error(_))),
            "{corrupt:?}"
        );
        let _ = std::fs::remove_file(junk);
    }

    #[test]
    fn portcheck_reports_an_unusable_map_first() {
        let mut cfg =
            Config::from_yaml(include_str!("../../../examples/config/full-stack.yaml")).unwrap();
        cfg.portcheck = Some(pocketops_core::config::PortCheck {
            expected: Some("/nonexistent/ports.yaml".into()),
            interface: "eth0".into(),
        });
        // Tools that don't exist: the check reports them, never panics.
        let tools = Tools {
            lldpcli: "/nonexistent/lldpcli".into(),
            ip: "/nonexistent/ip".into(),
        };
        let r = portcheck(&cfg, &tools);
        assert_eq!(
            r.lines[0].topic,
            pocketops_core::portcheck::verdict::Topic::Map
        );
        assert!(r.compared());
    }

    #[test]
    fn workers_with_nothing_to_read_start_and_stop() {
        let cfg =
            Arc::new(Config::from_yaml("unlock: none\nsources: {}\nscreens: [home]\n").unwrap());
        let (tx, _rx) = mpsc::channel();
        let w = Workers::start(&cfg, Arc::new(SecretStore::new()), &tx);
        assert!(w.handles.is_empty());
        w.refresh();
        w.stop();
    }

    #[test]
    fn the_loop_draws_takes_keys_and_quits_cleanly() {
        use pocketops_core::console::keys::Key;
        let cfg =
            Config::from_yaml("unlock: none\nsources: {}\nscreens: [home, portcheck]\n").unwrap();
        let (tx, rx) = mpsc::channel();
        // Tile 1 (Portcheck), back to HOME, quit.
        for k in [Key::Char('1'), Key::Escape, Key::Ctrl('q')] {
            tx.send(Msg::App(Event::Key(k))).unwrap();
        }
        let mut frames = 0;
        let mut last_blank = false;
        event_loop(
            cfg,
            "/nonexistent".into(),
            &NoHandoff,
            ScreenPower::NONE,
            tx,
            &rx,
            |f| {
                frames += 1;
                last_blank = f.as_bytes().iter().all(|b| *b == 0);
                Ok(())
            },
        )
        .unwrap();
        assert!(frames >= 2, "drew before quitting ({frames})");
        assert!(last_blank, "left a blank screen for the launcher");
    }

    /// Records what the loop asked of the backlight.
    #[derive(Default)]
    struct RecordBacklight(std::cell::RefCell<Vec<&'static str>>);

    impl Backlight for RecordBacklight {
        fn set(&self, on: bool) {
            self.0.borrow_mut().push(if on { "on" } else { "off" });
        }
        fn restore(&self) {
            self.0.borrow_mut().push("restore");
        }
    }

    #[test]
    fn quit_after_waking_restores_the_backlight() {
        use pocketops_core::console::keys::Key;
        let cfg = Config::from_yaml("unlock: none\nsources: {}\nscreens: [home]\n").unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::App(Event::Tick)).unwrap();
        // The first Ctrl-Q only wakes the dark screen; the second quits.
        tx.send(Msg::App(Event::Key(Key::Ctrl('q')))).unwrap();
        tx.send(Msg::App(Event::Key(Key::Ctrl('q')))).unwrap();
        let b = RecordBacklight::default();
        let exit = event_loop(
            cfg,
            "/nonexistent".into(),
            &NoHandoff,
            ScreenPower {
                backlight: &b,
                off_after: Some(Duration::ZERO),
            },
            tx,
            &rx,
            |_| Ok(()),
        )
        .unwrap();
        assert!(matches!(exit, Exit::Quit));
        assert_eq!(*b.0.borrow(), ["off", "on", "restore"]);
    }

    #[test]
    fn a_fatal_error_while_dark_restores_the_backlight() {
        let cfg = Config::from_yaml("unlock: none\nsources: {}\nscreens: [home]\n").unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::App(Event::Tick)).unwrap();
        tx.send(Msg::Fatal("keyboard: gone".into())).unwrap();
        let b = RecordBacklight::default();
        event_loop(
            cfg,
            "/nonexistent".into(),
            &NoHandoff,
            ScreenPower {
                backlight: &b,
                off_after: Some(Duration::ZERO),
            },
            tx,
            &rx,
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(*b.0.borrow(), ["off", "restore"]);
    }

    #[test]
    fn idle_ticks_push_no_frames_to_the_screen() {
        use pocketops_core::console::keys::Key;
        // Battery: every pushed frame is a full transfer to the SPI display.
        // Ticks that change nothing on screen must not push one.
        let cfg = Config::from_yaml("unlock: none\nsources: {}\nscreens: [home]\n").unwrap();
        let (tx, rx) = mpsc::channel();
        for _ in 0..20 {
            tx.send(Msg::App(Event::Tick)).unwrap();
        }
        tx.send(Msg::App(Event::Key(Key::Ctrl('q')))).unwrap();
        let mut frames = 0;
        event_loop(
            cfg,
            "/nonexistent".into(),
            &NoHandoff,
            ScreenPower::NONE,
            tx,
            &rx,
            |_| {
                frames += 1;
                Ok(())
            },
        )
        .unwrap();
        // First HOME, the blank one on quit, and at most one more if the
        // clock's minute turns during the test.
        assert!(frames <= 3, "pushed {frames} frames for 20 idle ticks");
    }

    #[test]
    fn a_fatal_message_stops_the_loop_with_its_reason() {
        let cfg = Config::from_yaml("unlock: none\nsources: {}\nscreens: [home]\n").unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::Fatal("keyboard: gone".into())).unwrap();
        let err = event_loop(
            cfg,
            "/nonexistent".into(),
            &NoHandoff,
            ScreenPower::NONE,
            tx,
            &rx,
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(err, "keyboard: gone");
    }

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(name: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("pocketops-shell-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn paths(&self) -> Paths {
            Paths {
                config: self.0.join("config.yaml"),
                store: self.0.join("secrets.store"),
            }
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const NEEDS_STORE: &str = "unlock: pin\nsources:\n  pve:\n    type: proxmox\n    url: https://127.0.0.1:1\n    token_id: pocketops@pve!ro\n    token_secret: { secret: pve }\nscreens: [home, proxmox]\n";
    // Invalid: not a serial device path.
    const INVALID: &str = "unlock: none\nsources: {}\nconsole: { device: /etc/shadow }\n";
    const NO_SECRETS: &str = "unlock: none\nsources: {}\nscreens: [home]\n";

    #[test]
    fn missing_or_broken_config_starts_setup() {
        let t = Tmp::new("startup");
        let p = t.paths();
        assert!(matches!(startup(&p), Startup::OpenSetup(_)), "missing");
        std::fs::write(&p.config, INVALID).unwrap();
        assert!(matches!(startup(&p), Startup::OpenSetup(_)), "invalid");
        std::fs::write(&p.config, "not: [yaml").unwrap();
        assert!(matches!(startup(&p), Startup::OpenSetup(_)), "unparsable");
        std::fs::write(&p.config, NEEDS_STORE).unwrap();
        match startup(&p) {
            Startup::OpenSetup(why) => assert!(why.contains("secrets.store"), "{why}"),
            Startup::Run(_) => panic!("store missing"),
        }
        std::fs::write(&p.store, b"x").unwrap();
        assert!(matches!(startup(&p), Startup::Run(_)), "store present");
        std::fs::write(&p.config, NO_SECRETS).unwrap();
        std::fs::remove_file(&p.store).unwrap();
        assert!(matches!(startup(&p), Startup::Run(_)), "no store needed");
    }

    fn options(w: &pocketops_core::setup::wizard::Wizard) -> Vec<String> {
        match w.question().kind {
            pocketops_core::setup::wizard::Ask::Choose { options, .. } => options,
            _ => Vec::new(),
        }
    }

    #[test]
    fn setup_start_picks_fresh_broken_or_edit() {
        let t = Tmp::new("start");
        let p = t.paths();
        assert_eq!(setup_start(&p).question().title, "Set up pocketops");
        std::fs::write(&p.config, INVALID).unwrap();
        let w = setup_start(&p);
        assert_eq!(w.question().title, "pocketops can't start with this setup");
        assert!(
            w.question().body.join(" ").contains("serial"),
            "the reason is shown"
        );
        std::fs::write(&p.config, NO_SECRETS).unwrap();
        assert_eq!(setup_start(&p).question().title, "Change the setup");
    }

    #[test]
    fn repairable_only_when_config_parses_and_store_exists() {
        // A valid config whose store exists opens in edit: after unlocking,
        // missing secrets are asked for first (the repair).
        let t = Tmp::new("repair");
        let p = t.paths();
        std::fs::write(&p.config, NEEDS_STORE).unwrap();
        std::fs::write(&p.store, b"x").unwrap();
        assert_eq!(
            setup_start(&p).question().title,
            "Unlock to change the setup"
        );
        // Without the store, or with a config that doesn't parse, only start
        // over or quit.
        std::fs::remove_file(&p.store).unwrap();
        assert_eq!(options(&setup_start(&p)), ["start over", "quit"]);
        std::fs::write(&p.config, INVALID).unwrap();
        assert_eq!(options(&setup_start(&p)), ["start over", "quit"]);
    }

    #[test]
    fn home_s_key_requests_setup_and_stops_workers() {
        use pocketops_core::console::keys::Key;
        let cfg = Arc::new(Config::from_yaml(NO_SECRETS).unwrap());
        let (tx, _rx) = mpsc::channel();
        let store = Arc::new(SecretStore::new());
        let mut shell = Shell {
            cfg: Arc::clone(&cfg),
            handoff: &NoHandoff,
            backlight: &NoBacklight,
            key: None,
            store_path: "/nonexistent".into(),
            tx: tx.clone(),
            store: Some(Arc::clone(&store)),
            workers: Some(Workers::start(&cfg, Arc::clone(&store), &tx)),
            console: None,
        };
        drop(store);
        assert!(matches!(shell.run(Command::OpenSetup), Next::OpenSetup));
        assert!(
            shell.store.is_none() && shell.workers.is_none(),
            "the same cleanup as Quit"
        );

        // Through the loop: `s` on HOME ends it with OpenSetup and a blank screen.
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::App(Event::Key(Key::Char('s')))).unwrap();
        let mut last_blank = false;
        let exit = event_loop(
            (*cfg).clone(),
            "/nonexistent".into(),
            &NoHandoff,
            ScreenPower::NONE,
            tx,
            &rx,
            |f| {
                last_blank = f.as_bytes().iter().all(|b| *b == 0);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(exit, Exit::OpenSetup);
        assert!(last_blank);
    }

    #[test]
    fn a_pin_without_a_store_opens_setup() {
        let t = Tmp::new("pin-no-store");
        let p = t.paths();
        std::fs::write(&p.config, "unlock: pin\nsources: {}\nscreens: [home]\n").unwrap();
        assert!(matches!(startup(&p), Startup::OpenSetup(_)));
        assert_eq!(options(&setup_start(&p)), ["start over", "quit"]);
    }

    #[test]
    fn leaving_device_setup_goes_back_to_the_launcher_when_nothing_can_run() {
        use crate::setup_cli::{EXIT_SETUP_QUIT, Outcome};
        let t = Tmp::new("exit");
        let p = t.paths();
        // No config: quitting or a refused setup must not restart the app
        // (which would open setup again).
        assert_eq!(setup_exit_code(&Ok(Outcome::Quit), &p), EXIT_NOTHING_TO_RUN);
        assert_eq!(
            setup_exit_code(&Err("busy".into()), &p),
            EXIT_NOTHING_TO_RUN
        );
        std::fs::write(&p.config, NO_SECRETS).unwrap();
        assert_eq!(setup_exit_code(&Ok(Outcome::Quit), &p), EXIT_SETUP_QUIT);
        assert_eq!(setup_exit_code(&Ok(Outcome::Saved), &p), 0);
        assert_eq!(
            setup_exit_code(&Err("busy".into()), &p),
            EXIT_NOTHING_TO_RUN
        );
        assert_eq!(
            setup_exit_code(&Ok(Outcome::Incomplete), &p),
            EXIT_NOTHING_TO_RUN
        );
    }

    #[test]
    fn forgot_is_a_flag_after_setup() {
        assert_eq!(
            mode(s(&["--setup", "--forgot"])),
            (Mode::DeviceForgot, s(&[]))
        );
        assert_eq!(
            mode(s(&["--setup", "--forgot", "--config", "/c"])),
            (Mode::DeviceForgot, s(&["--config", "/c"]))
        );
        // Only right after --setup.
        assert_eq!(mode(s(&["--forgot"])), (Mode::Run, s(&["--forgot"])));
        assert_eq!(EXIT_FORGOT, 13);
    }

    #[test]
    fn setup_start_forgot_skips_the_passphrase_only_with_a_store() {
        let t = Tmp::new("forgot");
        let p = t.paths();
        std::fs::write(&p.config, NEEDS_STORE).unwrap();
        std::fs::write(&p.store, b"x").unwrap();
        assert_eq!(
            setup_start_forgot(&p).question().title,
            "Forgot your passphrase?"
        );
        // Anything else starts as usual.
        std::fs::remove_file(&p.store).unwrap();
        assert_eq!(options(&setup_start_forgot(&p)), ["start over", "quit"]);
        std::fs::remove_file(&p.config).unwrap();
        assert_eq!(setup_start_forgot(&p).question().title, "Set up pocketops");
    }

    #[test]
    fn tab_on_the_unlock_screen_ends_the_run_with_forgot() {
        use pocketops_core::console::keys::Key;
        let cfg = Config::from_yaml(NEEDS_STORE).unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send(Msg::App(Event::Key(Key::Tab))).unwrap();
        let exit = event_loop(
            cfg,
            "/nonexistent".into(),
            &NoHandoff,
            ScreenPower::NONE,
            tx,
            &rx,
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(exit, Exit::Forgot);
    }

    /// A keyring stand-in: holds one key to take, records what is given.
    #[derive(Default)]
    struct FakeKeyring {
        held: std::cell::RefCell<Option<StoreKey>>,
        given: std::cell::RefCell<Vec<StoreKey>>,
    }

    impl Handoff for FakeKeyring {
        fn take(&self) -> Option<StoreKey> {
            self.held.borrow_mut().take()
        }
        fn give(&self, key: &StoreKey) {
            self.given.borrow_mut().push(key.clone());
        }
    }

    /// A PIN-locked config with its store on disk; returns the store's key.
    fn pin_pair(p: &Paths) -> StoreKey {
        use pocketops_core::secrets::Seal;
        std::fs::write(&p.config, NEEDS_STORE).unwrap();
        let mut store = SecretStore::new();
        store
            .insert("pve", SecretString::from("pve-token".to_owned()))
            .unwrap();
        let (bytes, key) = store
            .seal(&Seal::Passphrase(SecretString::from(
                "correct horse".to_owned(),
            )))
            .unwrap();
        std::fs::write(&p.store, bytes).unwrap();
        key
    }

    fn run_keys(p: &Paths, ring: &FakeKeyring, keys: &[Key]) -> Exit {
        let cfg = Config::from_path(&p.config).unwrap();
        let (tx, rx) = mpsc::channel();
        for k in keys {
            tx.send(Msg::App(Event::Key(*k))).unwrap();
        }
        event_loop(
            cfg,
            p.store.clone(),
            ring,
            ScreenPower::NONE,
            tx,
            &rx,
            |_| Ok(()),
        )
        .unwrap()
    }

    use pocketops_core::console::keys::Key;

    #[test]
    fn a_key_from_setup_starts_unlocked_and_goes_back_to_setup() {
        let t = Tmp::new("handoff-in");
        let p = t.paths();
        let ring = FakeKeyring::default();
        *ring.held.borrow_mut() = Some(pin_pair(&p));
        // `s` only opens setup from HOME: the app is running, not locked.
        assert_eq!(run_keys(&p, &ring, &[Key::Char('s')]), Exit::OpenSetup);
        let given = ring.given.borrow();
        assert_eq!(given.len(), 1, "the key goes on to setup");
        let bytes = std::fs::read(&p.store).unwrap();
        assert!(SecretStore::decrypt_with_key(&bytes, &given[0]).is_ok());
        assert!(ring.held.borrow().is_none(), "taken");
    }

    #[test]
    fn locking_drops_the_key() {
        let t = Tmp::new("handoff-lock");
        let p = t.paths();
        let key = pin_pair(&p);
        let ring = FakeKeyring::default();
        let cfg = Arc::new(Config::from_path(&p.config).unwrap());
        let (tx, _rx) = mpsc::channel();
        let mut shell = Shell {
            cfg,
            handoff: &ring,
            backlight: &NoBacklight,
            key: Some(key),
            store_path: p.store.clone(),
            tx,
            store: None,
            workers: None,
            console: None,
        };
        shell.run(Command::Lock);
        assert!(matches!(shell.run(Command::OpenSetup), Next::OpenSetup));
        assert!(ring.given.borrow().is_empty(), "nothing after L");
    }

    #[test]
    fn a_key_for_another_store_leaves_the_app_locked() {
        let t = Tmp::new("handoff-stale");
        let p = t.paths();
        let other = Tmp::new("handoff-stale-other");
        let stale = pin_pair(&other.paths());
        pin_pair(&p);
        let ring = FakeKeyring::default();
        *ring.held.borrow_mut() = Some(stale);
        // Locked: Tab is the unlock screen's "forgot".
        assert_eq!(run_keys(&p, &ring, &[Key::Tab]), Exit::Forgot);
        assert!(ring.given.borrow().is_empty());
    }

    #[test]
    fn device_setup_is_a_leading_flag() {
        assert_eq!(mode(s(&["--setup"])), (Mode::DeviceSetup, s(&[])));
        assert_eq!(
            mode(s(&["--setup", "--config", "/c"])),
            (Mode::DeviceSetup, s(&["--config", "/c"]))
        );
    }

    #[test]
    fn the_clock_is_hh_mm() {
        let c = clock();
        assert_eq!(c.len(), 5);
        assert_eq!(c.as_bytes()[2], b':');
    }
}
