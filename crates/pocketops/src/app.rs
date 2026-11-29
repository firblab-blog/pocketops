//! The app as a state machine: [`Event`]s in (keys, source updates, check
//! results, console bytes, ticks), [`Command`]s out (unlock, start or stop
//! the workers, refresh, run a check, talk to the serial port), and a frame
//! drawn from the state on demand.
//!
//! It does no I/O and keeps no secrets (the shell holds the unlocked store
//! and the serial port), so every behaviour is tested here without a device:
//! unlock and lock, screen routing and keys, staleness, the PORTCHECK and
//! CONSOLE flows.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use pocketops_core::config::{Config, Screen};
use pocketops_core::console::Outcome;
use pocketops_core::console::keys::{Action, Key, Keys};
use pocketops_core::console::term::Term;
use pocketops_core::launcher::{self, Badge, Dir, Grid, Tile};
use pocketops_core::model::{AreaStatus, Health, Snapshot};
use pocketops_core::portcheck::verdict::Report;
use pocketops_core::unlock::{self, Unlocker};
use pocketops_fb::screens::{self, Nav};
use pocketops_fb::widgets;
use secrecy::SecretString;

use crate::sources::{self, Row, Update};

/// How long the TX indicator stays lit after a key goes out.
const TX_LIT: Duration = Duration::from_millis(300);

/// Something that happened.
#[derive(Debug)]
pub enum Event {
    /// A key from the keyboard.
    Key(Key),
    /// The shell tried to decrypt the store (after [`Command::Unlock`]).
    Unlocked(UnlockResult),
    /// A source was read.
    Update {
        /// The source's name.
        source: String,
        /// When.
        at: Instant,
        /// What came back.
        update: Update,
    },
    /// A port check finished (after [`Command::RunPortcheck`]).
    Portcheck(Report),
    /// The serial port opened (after [`Command::OpenConsole`]).
    ConsoleOpened,
    /// Bytes from the serial device.
    ConsoleBytes(Vec<u8>),
    /// The serial port closed or couldn't open; a safe reason.
    ConsoleClosed(String),
    /// Time passed (for staleness, ages and the TX indicator).
    Tick,
}

/// How an unlock attempt went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockResult {
    /// The store decrypted; the shell holds it.
    Ok,
    /// Wrong passphrase.
    Wrong,
    /// The store opened but lacks these secrets the config names: setup
    /// asks for them.
    Missing(Vec<String>),
    /// Any other problem (missing or corrupt store); safe text.
    Error(String),
}

/// Something the shell must do.
#[derive(Debug)]
pub enum Command {
    /// Decrypt the store with this passphrase, then send
    /// [`Event::Unlocked`].
    Unlock(SecretString),
    /// Start a refresh worker for each of [`sources::polled`].
    StartWorkers,
    /// Stop and join every worker, close the serial port, then drop the
    /// unlocked store.
    Lock,
    /// Read every source now.
    RefreshNow,
    /// Run a port check, then send [`Event::Portcheck`].
    RunPortcheck,
    /// Open the serial port, then send [`Event::ConsoleOpened`] or
    /// [`Event::ConsoleClosed`].
    OpenConsole,
    /// Send these bytes (keys the user typed).
    ConsoleWrite(Vec<u8>),
    /// Send a serial BREAK (the user confirmed it).
    ConsoleBreak,
    /// Quit back to the launcher: stop everything, drop the store, release
    /// the keyboard.
    Quit,
    /// The same as [`Command::Quit`], then exit with the "open setup" code
    /// so the launch script starts setup.
    OpenSetup,
    /// [`Command::OpenSetup`] for a forgotten passphrase (Tab on the unlock
    /// screen): setup opens on "Forgot your passphrase?".
    Forgot,
    /// Turn the backlight on (`true`) or off: off after the device's screen
    /// timeout with no key pressed, on with the next key.
    Backlight(bool),
}

#[derive(Debug)]
enum Phase {
    Locked(Unlocker),
    Unlocking,
    Running,
}

#[derive(Debug, Default)]
struct SourceState {
    every: Duration,
    stale_after: Duration,
    last_ok: Option<(Instant, Update)>,
    last_err: Option<(Instant, Update)>,
}

/// What a source's data means right now.
enum Freshness<'a> {
    /// No read has finished yet.
    Waiting,
    /// Current data.
    Current(&'a Update),
    /// Data that can't be trusted: the last read failed, or the last good
    /// read is older than `stale_after`. Carries the last good data, if
    /// any, its age, and the failure, if any.
    Stale {
        data: Option<&'a Update>,
        age: Option<Duration>,
        error: Option<&'a Update>,
    },
}

#[derive(Debug, Default)]
struct ConsoleState {
    open: bool,
    opening: bool,
    term: Term,
    keys: Keys,
    closed: Option<String>,
    last_tx: Option<Instant>,
}

#[derive(Debug, Default)]
struct Views {
    proxmox: screens::proxmox::View,
    alerts: screens::alerts::View,
    kuma: screens::kuma::View,
    k8s: screens::k8s::View,
    portcheck: screens::portcheck::View,
    console: screens::console::View,
}

/// The app.
#[derive(Debug)]
pub struct App {
    cfg: Config,
    phase: Phase,
    /// The screen open on top of HOME (`None`: HOME itself).
    current: Option<Screen>,
    /// HOME's tiles (from the sources) and the selected one.
    tiles: Vec<Tile>,
    home: usize,
    sources: BTreeMap<String, SourceState>,
    views: Views,
    checking: bool,
    report: Option<Report>,
    console: ConsoleState,
    dirty: bool,
    /// When the last key was pressed (the idle clock).
    last_key: Instant,
    /// Whether the backlight is on.
    screen_on: bool,
    /// The device's screen timeout (`None` = never), from the launcher.
    off_after: Option<Duration>,
}

/// Mark `a` stale: never healthy, with its age.
fn stale(mut a: AreaStatus, why: &str, age: Option<Duration>) -> AreaStatus {
    a.health = Health::Unknown;
    a.summary = match age {
        Some(d) => format!("stale {}: {why}", widgets::fmt_age(d)),
        None => why.to_owned(),
    };
    a.since = age;
    a
}

fn error_area(u: &Update) -> Option<&AreaStatus> {
    match u {
        Update::Proxmox(Err(a)) | Update::Kuma(Err(a)) | Update::Alertmanager(Err(a)) => Some(a),
        _ => None,
    }
}

impl App {
    /// A new app for `cfg`, with the commands to run first (with
    /// `unlock: none` the workers start right away).
    #[must_use]
    pub fn new(cfg: Config, now: Instant) -> (Self, Vec<Command>) {
        let sources = sources::polled(&cfg)
            .into_iter()
            .map(|name| {
                let (every, stale_after) = cfg.refresh.for_source(&name);
                (
                    name,
                    SourceState {
                        every,
                        stale_after,
                        ..SourceState::default()
                    },
                )
            })
            .collect();
        let locked = cfg.unlock == pocketops_core::config::Unlock::Pin;
        let tiles = launcher::tiles(&cfg);
        let app = Self {
            cfg,
            phase: if locked {
                Phase::Locked(Unlocker::new())
            } else {
                Phase::Running
            },
            current: None,
            tiles,
            home: 0,
            sources,
            views: Views::default(),
            checking: false,
            report: None,
            console: ConsoleState::default(),
            dirty: true,
            last_key: now,
            screen_on: true,
            off_after: None,
        };
        let commands = if locked {
            Vec::new()
        } else {
            vec![Command::StartWorkers]
        };
        (app, commands)
    }

    /// Whether the screen needs redrawing; clears the flag.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// How often the source called `name` is read (for its worker).
    #[must_use]
    pub fn refresh_every(&self, name: &str) -> Option<Duration> {
        self.sources.get(name).map(|s| s.every)
    }

    /// The screen shown (`None` while locked).
    #[must_use]
    pub fn screen(&self) -> Option<Screen> {
        match self.phase {
            Phase::Running => Some(self.current.unwrap_or(Screen::Home)),
            _ => None,
        }
    }

    /// Turn the screen off after `after` with no key pressed (`None` =
    /// never). The shell passes the launcher's setting.
    pub const fn set_screen_off_after(&mut self, after: Option<Duration>) {
        self.off_after = after;
    }

    /// Whether the backlight is on.
    #[must_use]
    pub const fn screen_on(&self) -> bool {
        self.screen_on
    }

    /// Turn the screen off and lock when idle long enough.
    fn idle(&mut self, now: Instant) -> Vec<Command> {
        let idle = now.saturating_duration_since(self.last_key);
        let mut out = Vec::new();
        if matches!(self.phase, Phase::Running)
            && self.cfg.idle.lock_after().is_some_and(|l| idle >= l)
        {
            out.extend(self.lock());
        }
        if self.screen_on && self.off_after.is_some_and(|d| idle >= d) {
            self.screen_on = false;
            out.push(Command::Backlight(false));
        }
        out
    }

    /// Handle an event.
    pub fn on(&mut self, event: Event, now: Instant) -> Vec<Command> {
        self.dirty = true;
        match event {
            Event::Key(k) => self.key(k, now),
            Event::Unlocked(result) => self.unlocked(result, now),
            Event::Update { source, at, update } => {
                if matches!(self.phase, Phase::Running)
                    && let Some(st) = self.sources.get_mut(&source)
                {
                    if update.failed() {
                        st.last_err = Some((at, update));
                    } else {
                        st.last_ok = Some((at, update));
                        st.last_err = None;
                    }
                }
                Vec::new()
            }
            Event::Portcheck(report) => {
                self.checking = false;
                if matches!(self.phase, Phase::Running) {
                    self.report = Some(report);
                }
                Vec::new()
            }
            Event::ConsoleOpened => {
                self.console.opening = false;
                self.console.open = matches!(self.phase, Phase::Running);
                self.console.closed = None;
                Vec::new()
            }
            Event::ConsoleBytes(bytes) => {
                if self.console.open {
                    self.console.term.feed(&bytes);
                }
                Vec::new()
            }
            Event::ConsoleClosed(reason) => {
                self.console.open = false;
                self.console.opening = false;
                self.console.closed = Some(reason);
                self.console.keys.reset();
                Vec::new()
            }
            // Ages, staleness, the unlock backoff and the TX indicator
            // change with time: the shell ticks about once a second.
            Event::Tick => self.idle(now),
        }
    }

    fn unlocked(&mut self, result: UnlockResult, now: Instant) -> Vec<Command> {
        if !matches!(self.phase, Phase::Unlocking) {
            return Vec::new();
        }
        let mut u = Unlocker::new();
        match result {
            UnlockResult::Ok => {
                self.phase = Phase::Running;
                return vec![Command::StartWorkers];
            }
            UnlockResult::Missing(_) => return vec![Command::OpenSetup],
            UnlockResult::Wrong => u.report_failure(now),
            UnlockResult::Error(e) => u.report_error(e),
        }
        self.phase = Phase::Locked(u);
        Vec::new()
    }

    /// Start running without the unlock screen: the shell opened the store
    /// with a key setup handed over (U5). Only from the unlock screen.
    pub fn resume(&mut self) -> Vec<Command> {
        if !matches!(self.phase, Phase::Locked(_)) {
            return Vec::new();
        }
        self.phase = Phase::Running;
        self.dirty = true;
        vec![Command::StartWorkers]
    }

    /// Lock: back to the unlock screen with everything shown so far
    /// forgotten; the shell stops the workers and drops the store.
    fn lock(&mut self) -> Vec<Command> {
        if self.cfg.unlock != pocketops_core::config::Unlock::Pin {
            return Vec::new();
        }
        self.phase = Phase::Locked(Unlocker::new());
        for st in self.sources.values_mut() {
            st.last_ok = None;
            st.last_err = None;
        }
        self.report = None;
        self.checking = false;
        self.console.term.wipe();
        self.console.keys.reset();
        self.console.open = false;
        self.console.opening = false;
        self.console.closed = None;
        self.views = Views::default();
        self.current = None;
        vec![Command::Lock]
    }

    /// Open HOME's tile `index` (number keys, Enter on HOME): its screen,
    /// or setup for the Setup tile. An index past the last tile does
    /// nothing.
    fn open(&mut self, index: usize) -> Vec<Command> {
        let Some(tile) = self.tiles.get(index).copied() else {
            return Vec::new();
        };
        self.home = index;
        match tile {
            Tile::Setup => vec![Command::OpenSetup],
            Tile::Screen(screen) => {
                self.current = Some(screen);
                if screen == Screen::Console && !self.console.open && !self.console.opening {
                    self.console.opening = true;
                    return vec![Command::OpenConsole];
                }
                Vec::new()
            }
        }
    }

    fn key(&mut self, key: Key, now: Instant) -> Vec<Command> {
        self.last_key = now;
        // The key that wakes the screen only wakes it: nothing on a dark
        // screen is acted on (no quit, lock, setup or PIN digit).
        if !self.screen_on {
            self.screen_on = true;
            return vec![Command::Backlight(true)];
        }
        // Ctrl-Q quits from anywhere, the unlock screen included, except
        // an open CONSOLE, where it is a real control character (XON) for
        // the device; Ctrl-T q leaves the console first.
        let console_open = matches!(self.phase, Phase::Running)
            && self.screen() == Some(Screen::Console)
            && self.console.open;
        if key == Key::Ctrl('q') && !console_open {
            return vec![Command::Quit];
        }
        match &mut self.phase {
            Phase::Unlocking => Vec::new(),
            // Tab isn't a passphrase character: it opens setup on "Forgot
            // your passphrase?", so the device is never stuck here.
            Phase::Locked(_) if key == Key::Tab => vec![Command::Forgot],
            Phase::Locked(u) => {
                let k = match key {
                    Key::Char(c) => unlock::Key::Char(c),
                    Key::Backspace => unlock::Key::Backspace,
                    Key::Enter => unlock::Key::Enter,
                    Key::Escape => unlock::Key::Escape,
                    _ => return Vec::new(),
                };
                match u.handle(k, now) {
                    unlock::Action::None => Vec::new(),
                    unlock::Action::Submit(pass) => {
                        self.phase = Phase::Unlocking;
                        vec![Command::Unlock(pass)]
                    }
                }
            }
            Phase::Running => match self.screen() {
                Some(Screen::Console) if self.console.open => self.console_key(key, now),
                Some(screen) => self.screen_key(screen, key),
                None => Vec::new(),
            },
        }
    }

    fn console_key(&mut self, key: Key, now: Instant) -> Vec<Command> {
        let action = self.console.keys.on(key);
        let scrollback = self.console.term.scrollback_len();
        let outcome = match &action {
            Action::Send(_) => Outcome::Sent,
            Action::Break => Outcome::BreakSent,
            Action::Zoom => Outcome::Zoom,
            Action::Page(back) => Outcome::Page(*back),
            _ => Outcome::Nothing,
        };
        self.views.console = self.views.console.on(outcome, scrollback);
        match action {
            Action::Send(bytes) => {
                self.console.last_tx = Some(now);
                vec![Command::ConsoleWrite(bytes)]
            }
            Action::Break => {
                self.console.last_tx = Some(now);
                vec![Command::ConsoleBreak]
            }
            Action::Leave => {
                self.current = None;
                Vec::new()
            }
            Action::Screen(n) => self.open(usize::from(n) - 1),
            Action::Lock => self.lock(),
            Action::Prefix
            | Action::ConfirmBreak
            | Action::Cancelled
            | Action::Zoom
            | Action::Page(_) => Vec::new(),
        }
    }

    fn screen_key(&mut self, screen: Screen, key: Key) -> Vec<Command> {
        // f/z/x/c move without Fn (an open console never gets here).
        let key = key.plain_arrows();
        if screen == Screen::Home {
            let dir = match key {
                Key::Left => Some(Dir::Left),
                Key::Right => Some(Dir::Right),
                Key::Up => Some(Dir::Up),
                Key::Down => Some(Dir::Down),
                _ => None,
            };
            if let Some(d) = dir {
                self.home = Grid::new(self.tiles.len(), self.home).step(d).selected();
                return Vec::new();
            }
            if key == Key::Enter {
                return self.open(Grid::new(self.tiles.len(), self.home).selected());
            }
        }
        let nav = match key {
            Key::Char(d @ '1'..='9') => return self.open(usize::from(d as u8 - b'1')),
            Key::Char('L') => return self.lock(),
            Key::Char('s') if screen == Screen::Home => return vec![Command::OpenSetup],
            Key::Char('r') => {
                return match screen {
                    Screen::Portcheck if !self.checking => {
                        self.checking = true;
                        vec![Command::RunPortcheck]
                    }
                    Screen::Portcheck => Vec::new(),
                    Screen::Console => {
                        self.console.opening = true;
                        vec![Command::OpenConsole]
                    }
                    _ => vec![Command::RefreshNow],
                };
            }
            Key::Up => Nav::Up,
            Key::Down => Nav::Down,
            Key::Enter => Nav::Enter,
            Key::Escape | Key::Backspace => Nav::Back,
            _ => return Vec::new(),
        };
        if screen == Screen::Home {
            return Vec::new();
        }
        let before = self.view_of(screen);
        match screen {
            Screen::Kuma => {
                if let Some(Update::Kuma(Ok(s))) = self.first_fresh(Kind::Kuma) {
                    self.views.kuma = self.views.kuma.on(nav, s);
                }
            }
            Screen::Proxmox => {
                if let Some(Update::Proxmox(Ok(s))) = self.first_fresh(Kind::Proxmox) {
                    let v = self.views.proxmox.on(nav, s);
                    self.views.proxmox = v;
                }
            }
            Screen::Alerts => {
                if let Some(Update::Alertmanager(Ok(a))) = self.first_fresh(Kind::Alertmanager) {
                    let v = self.views.alerts.on(nav, a);
                    self.views.alerts = v;
                }
            }
            Screen::K8s => {
                let len = self.rows(Row::Home).len() + self.rows(Row::K8s).len();
                self.views.k8s = self.views.k8s.on(nav, len);
            }
            Screen::Portcheck => {
                if let Some(r) = &self.report {
                    self.views.portcheck = self.views.portcheck.on(nav, r);
                }
            }
            Screen::Home | Screen::Console => {}
        }
        // Back on a screen's top level (nothing left to go back to on it)
        // returns to HOME, with the same tile still selected.
        if nav == Nav::Back && self.view_of(screen) == before {
            self.current = None;
        }
        Vec::new()
    }

    /// A screen's view, to tell whether a key changed it.
    fn view_of(&self, screen: Screen) -> String {
        match screen {
            Screen::Kuma => format!("{:?}", self.views.kuma),
            Screen::Proxmox => format!("{:?}", self.views.proxmox),
            Screen::Alerts => format!("{:?}", self.views.alerts),
            Screen::K8s => format!("{:?}", self.views.k8s),
            Screen::Portcheck => format!("{:?}", self.views.portcheck),
            Screen::Home | Screen::Console => String::new(),
        }
    }

    fn freshness(st: &SourceState, now: Instant) -> Freshness<'_> {
        let ok = st.last_ok.as_ref();
        let age = ok.map(|(at, _)| now.saturating_duration_since(*at));
        match (ok, &st.last_err) {
            (None, None) => Freshness::Waiting,
            (_, Some((_, e))) => Freshness::Stale {
                data: ok.map(|(_, u)| u),
                age,
                error: Some(e),
            },
            (Some((_, u)), None) if age.is_some_and(|a| a > st.stale_after) => Freshness::Stale {
                data: Some(u),
                age,
                error: None,
            },
            (Some((_, u)), None) => Freshness::Current(u),
        }
    }

    /// The first source of `kind`'s current data (detail screens show the
    /// first source of their type).
    fn first_fresh(&self, kind: Kind) -> Option<&Update> {
        self.sources
            .iter()
            .filter(|(name, _)| kind.matches(self.cfg.sources.get(*name)))
            .find_map(|(_, st)| match &st.last_ok {
                Some((_, u)) if st.last_err.is_none() => Some(u),
                _ => None,
            })
    }

    /// The HOME/detail entry for `kind`'s first source at `now`.
    fn first_state(&self, kind: Kind) -> Option<&SourceState> {
        self.sources
            .iter()
            .find(|(name, _)| kind.matches(self.cfg.sources.get(*name)))
            .map(|(_, st)| st)
    }

    /// Every row of one kind (`Row::Home` or `Row::K8s`), staleness applied,
    /// in config order.
    fn rows(&self, which: fn(usize) -> Row) -> Vec<AreaStatus> {
        self.rows_at(which, None)
    }

    fn rows_at(&self, which: fn(usize) -> Row, now: Option<Instant>) -> Vec<AreaStatus> {
        let list = match which(0) {
            Row::Home(_) => &self.cfg.home.rows,
            Row::K8s(_) => &self.cfg.k8s.rows,
        };
        (0..list.len())
            .map(|i| {
                let id = which(i);
                let waiting =
                    AreaStatus::new(list[i].label.clone(), Health::Unknown, "?", "waiting");
                let Some(st) = self.sources.get(&list[i].source) else {
                    return waiting;
                };
                let find = |u: &Update| match u {
                    Update::Rows(rows) => {
                        rows.iter().find(|(r, _)| *r == id).map(|(_, a)| a.clone())
                    }
                    _ => None,
                };
                match now.map_or_else(
                    || match &st.last_ok {
                        Some((_, u)) => Freshness::Current(u),
                        None => Freshness::Waiting,
                    },
                    |n| Self::freshness(st, n),
                ) {
                    Freshness::Waiting => waiting,
                    Freshness::Current(u) => find(u).unwrap_or(waiting),
                    Freshness::Stale { data, age, error } => {
                        let why = error
                            .and_then(find)
                            .map_or_else(|| "no update".to_owned(), |a| a.summary);
                        match data.and_then(find) {
                            Some(a) => stale(a, &why, age),
                            None => error.and_then(find).unwrap_or(waiting),
                        }
                    }
                }
            })
            .collect()
    }

    /// The HOME snapshot at `now` (Unix seconds `wall` for alert ages).
    #[must_use]
    pub fn snapshot(&self, now: Instant, wall: i64) -> Snapshot {
        let mut areas = Vec::new();
        for (name, st) in &self.sources {
            let area_of = |u: &Update| -> Option<AreaStatus> {
                match u {
                    Update::Proxmox(Ok(s)) => Some(s.area()),
                    Update::Kuma(Ok(s)) => Some(s.area()),
                    Update::Alertmanager(Ok(a)) => Some(a.area_at(wall)),
                    Update::Rows(_) => None,
                    _ => error_area(u).cloned(),
                }
            };
            if matches!(
                self.cfg.sources.get(name),
                Some(pocketops_core::config::Source::Prometheus(_))
            ) {
                continue;
            }
            let label = Kind::of(self.cfg.sources.get(name)).label();
            areas.push(match Self::freshness(st, now) {
                Freshness::Waiting => AreaStatus::new(label, Health::Unknown, "?", "waiting"),
                Freshness::Current(u) => {
                    area_of(u).unwrap_or_else(|| AreaStatus::new(label, Health::Unknown, "?", "?"))
                }
                Freshness::Stale { data, age, error } => {
                    let why = error
                        .and_then(error_area)
                        .map_or("no update", |a| a.summary.as_str())
                        .to_owned();
                    match data.and_then(area_of) {
                        Some(a) => stale(a, &why, age),
                        None => error.and_then(error_area).cloned().unwrap_or_else(|| {
                            AreaStatus::new(label, Health::Unknown, "?", "waiting")
                        }),
                    }
                }
            });
        }
        areas.extend(self.rows_at(Row::Home, Some(now)));
        Snapshot { areas }
    }

    /// Draw the current state. `clock` is shown at the right of headers;
    /// `wall` is Unix seconds for alert ages.
    ///
    /// # Errors
    /// Propagates the draw target's error.
    pub fn draw<D>(
        &self,
        target: &mut D,
        now: Instant,
        wall: i64,
        clock: &str,
    ) -> Result<(), D::Error>
    where
        D: DrawTarget<Color = Rgb565>,
    {
        match &self.phase {
            Phase::Locked(u) => return screens::unlock::draw(target, &u.view(now), clock),
            Phase::Unlocking => return screens::unlock::draw_unlocking(target, clock),
            Phase::Running => {}
        }
        match self.screen() {
            None | Some(Screen::Home) => self.draw_home(target, now, wall, clock),
            Some(Screen::Proxmox) => self.draw_detail(target, Kind::Proxmox, now, wall, clock),
            Some(Screen::Alerts) => self.draw_detail(target, Kind::Alertmanager, now, wall, clock),
            Some(Screen::Kuma) => self.draw_kuma(target, now, clock),
            Some(Screen::K8s) => {
                let rows = self.k8s_rows(now);
                let any = self
                    .cfg
                    .home
                    .rows
                    .iter()
                    .chain(&self.cfg.k8s.rows)
                    .any(|r| {
                        self.sources
                            .get(&r.source)
                            .is_some_and(|s| s.last_ok.is_some() || s.last_err.is_some())
                    });
                let data = if any || rows.is_empty() {
                    screens::k8s::Data::Ready(&rows)
                } else {
                    screens::k8s::Data::Waiting
                };
                screens::k8s::draw(target, clock, data, self.views.k8s, None)
            }
            Some(Screen::Portcheck) => {
                let data = match (&self.report, self.checking) {
                    (r, true) => screens::portcheck::Data::Checking(r.as_ref()),
                    (Some(r), false) => screens::portcheck::Data::Ready(r),
                    (None, false) => screens::portcheck::Data::Idle,
                };
                screens::portcheck::draw(target, clock, data, &self.views.portcheck, None)
            }
            Some(Screen::Console) => {
                let (device, baud) = self.cfg.console.as_ref().map_or(("?".to_owned(), 0), |c| {
                    (c.device.display().to_string(), c.baud)
                });
                let reason = self
                    .console
                    .closed
                    .clone()
                    .unwrap_or_else(|| "opening...".to_owned());
                let data = if self.console.open {
                    screens::console::Data::Open {
                        term: &self.console.term,
                        device: &device,
                        baud,
                        waiting: self.console.keys.waiting(),
                        tx: self
                            .console
                            .last_tx
                            .is_some_and(|t| now.saturating_duration_since(t) < TX_LIT),
                    }
                } else {
                    screens::console::Data::Closed {
                        device: &device,
                        reason: &reason,
                    }
                };
                screens::console::draw(target, clock, data, self.views.console)
            }
        }
    }

    fn draw_detail<D>(
        &self,
        target: &mut D,
        kind: Kind,
        now: Instant,
        wall: i64,
        clock: &str,
    ) -> Result<(), D::Error>
    where
        D: DrawTarget<Color = Rgb565>,
    {
        let st = self.first_state(kind);
        let fresh = st.map_or(Freshness::Waiting, |s| Self::freshness(s, now));
        // A detail screen shows current data or why there is none: stale
        // data is not drawn as if it were current.
        let failed: Option<AreaStatus> = match &fresh {
            Freshness::Stale { error: Some(e), .. } => error_area(e).cloned(),
            Freshness::Stale { age, .. } => Some(stale(
                AreaStatus::new(kind.label(), Health::Unknown, "?", ""),
                "no update",
                *age,
            )),
            _ => None,
        };
        match (kind, &fresh, &failed) {
            (_, _, Some(a)) => match kind {
                Kind::Proxmox => screens::proxmox::draw(
                    target,
                    clock,
                    screens::proxmox::Data::Failed(a),
                    &self.views.proxmox,
                    None,
                ),
                _ => screens::alerts::draw(
                    target,
                    clock,
                    wall,
                    screens::alerts::Data::Failed(a),
                    &self.views.alerts,
                    None,
                ),
            },
            (Kind::Proxmox, Freshness::Current(Update::Proxmox(Ok(s))), None) => {
                screens::proxmox::draw(
                    target,
                    clock,
                    screens::proxmox::Data::Ready(s),
                    &self.views.proxmox,
                    None,
                )
            }
            (Kind::Alertmanager, Freshness::Current(Update::Alertmanager(Ok(a))), None) => {
                screens::alerts::draw(
                    target,
                    clock,
                    wall,
                    screens::alerts::Data::Ready(a),
                    &self.views.alerts,
                    None,
                )
            }
            (Kind::Proxmox, _, None) => screens::proxmox::draw(
                target,
                clock,
                screens::proxmox::Data::Waiting,
                &self.views.proxmox,
                None,
            ),
            _ => screens::alerts::draw(
                target,
                clock,
                wall,
                screens::alerts::Data::Waiting,
                &self.views.alerts,
                None,
            ),
        }
    }
}

impl App {
    /// KUMA: current data, or why there is none (a failed read, or data
    /// past `stale_after`, is never drawn as current).
    fn draw_kuma<D>(&self, target: &mut D, now: Instant, clock: &str) -> Result<(), D::Error>
    where
        D: DrawTarget<Color = Rgb565>,
    {
        let st = self.first_state(Kind::Kuma);
        let fresh = st.map_or(Freshness::Waiting, |s| Self::freshness(s, now));
        let failed: Option<AreaStatus> = match &fresh {
            Freshness::Stale { error: Some(e), .. } => error_area(e).cloned(),
            Freshness::Stale { age, .. } => Some(stale(
                AreaStatus::new(Kind::Kuma.label(), Health::Unknown, "?", ""),
                "no update",
                *age,
            )),
            _ => None,
        };
        let data = match (&fresh, &failed) {
            (_, Some(a)) => screens::kuma::Data::Failed(a),
            (Freshness::Current(Update::Kuma(Ok(s))), None) => screens::kuma::Data::Ready(s),
            _ => screens::kuma::Data::Waiting,
        };
        screens::kuma::draw(target, clock, data, self.views.kuma, None)
    }
}

impl App {
    /// A tile's health badge, from the same data the screen it opens uses
    /// (the first source of its kind): grey with no count while waiting,
    /// stale or failed (never green); a count of problem items when it
    /// warns or fails. Portcheck has one only after a check; Console and
    /// Setup never.
    #[must_use]
    pub fn badge(&self, tile: Tile, now: Instant, wall: i64) -> Option<Badge> {
        let grey = Some(Badge {
            health: Health::Unknown,
            count: None,
        });
        let of = |health: Health, problems: usize| {
            let count = matches!(health, Health::Warn | Health::Crit)
                .then(|| u32::try_from(problems).unwrap_or(u32::MAX));
            Some(Badge { health, count })
        };
        let current = |kind: Kind| match self.first_state(kind).map(|st| Self::freshness(st, now)) {
            Some(Freshness::Current(u)) => Some(u),
            _ => None,
        };
        match tile {
            Tile::Setup | Tile::Screen(Screen::Console | Screen::Home) => None,
            Tile::Screen(Screen::Portcheck) => self.report.as_ref().map(|r| Badge {
                health: r.worst(),
                count: None,
            }),
            Tile::Screen(Screen::Proxmox) => match current(Kind::Proxmox) {
                Some(Update::Proxmox(Ok(s))) => {
                    let bad = s.nodes.iter().filter(|n| n.health() != Health::Ok).count();
                    of(s.area().health, bad)
                }
                _ => grey,
            },
            Tile::Screen(Screen::Kuma) => match current(Kind::Kuma) {
                Some(Update::Kuma(Ok(s))) => {
                    let bad = s
                        .monitors
                        .iter()
                        .filter(|m| matches!(m.health(), Health::Warn | Health::Crit))
                        .count();
                    of(s.area().health, bad)
                }
                _ => grey,
            },
            Tile::Screen(Screen::Alerts) => match current(Kind::Alertmanager) {
                Some(Update::Alertmanager(Ok(a))) => {
                    let bad = a
                        .alerts
                        .iter()
                        .filter(|x| matches!(x.severity.health(), Health::Warn | Health::Crit))
                        .count();
                    of(a.area_at(wall).health, bad)
                }
                _ => grey,
            },
            Tile::Screen(Screen::K8s) => {
                let rows = self.k8s_rows(now);
                if rows.is_empty() || rows.iter().all(|r| r.summary == "waiting") {
                    return grey;
                }
                let worst = rows
                    .iter()
                    .map(|r| r.health)
                    .max()
                    .unwrap_or(Health::Unknown);
                let bad = rows
                    .iter()
                    .filter(|r| matches!(r.health, Health::Warn | Health::Crit))
                    .count();
                of(worst, bad)
            }
        }
    }

    /// The K8S screen's rows: HOME's PromQL rows first (HOME no longer
    /// lists rows since it became a launcher), then the K8S rows.
    fn k8s_rows(&self, now: Instant) -> Vec<AreaStatus> {
        let mut rows = self.rows_at(Row::Home, Some(now));
        rows.extend(self.rows_at(Row::K8s, Some(now)));
        rows
    }

    /// How old the oldest stale data is, for HOME's top bar (`None` when
    /// nothing shown is stale).
    fn stale_age(&self, now: Instant) -> Option<String> {
        self.sources
            .values()
            .filter_map(|st| match Self::freshness(st, now) {
                Freshness::Stale { age, .. } => age,
                _ => None,
            })
            .max()
            .map(widgets::fmt_age)
    }

    fn draw_home<D>(
        &self,
        target: &mut D,
        now: Instant,
        wall: i64,
        clock: &str,
    ) -> Result<(), D::Error>
    where
        D: DrawTarget<Color = Rgb565>,
    {
        let tiles: Vec<screens::launcher::HomeTile> = self
            .tiles
            .iter()
            .map(|t| {
                let (icon, label) = screens::launcher::icon_for(*t);
                screens::launcher::HomeTile {
                    icon,
                    label,
                    badge: self.badge(*t, now, wall),
                }
            })
            .collect();
        let items: Vec<(&str, Option<Badge>)> = tiles.iter().map(|t| (t.label, t.badge)).collect();
        let (health, line) = launcher::summary(&items);
        let grid = Grid::new(tiles.len(), self.home);
        let age = self.stale_age(now);
        screens::launcher::draw(target, &tiles, grid, (health, &line), age.as_deref(), clock)
    }
}

/// Source kinds with a detail screen or a HOME entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Proxmox,
    Kuma,
    Alertmanager,
    Other,
}

impl Kind {
    fn of(s: Option<&pocketops_core::config::Source>) -> Self {
        use pocketops_core::config::Source;
        match s {
            Some(Source::Proxmox(_)) => Self::Proxmox,
            Some(Source::UptimeKuma(_)) => Self::Kuma,
            Some(Source::Alertmanager(_)) => Self::Alertmanager,
            _ => Self::Other,
        }
    }

    fn matches(self, s: Option<&pocketops_core::config::Source>) -> bool {
        Self::of(s) == self
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Proxmox => pocketops_core::adapters::proxmox::LABEL,
            Self::Kuma => pocketops_core::adapters::uptime_kuma::LABEL,
            Self::Alertmanager => pocketops_core::adapters::alertmanager::LABEL,
            Self::Other => "?",
        }
    }
}
