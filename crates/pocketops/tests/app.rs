//! The app state machine, driven through its public API with sample data:
//! no device, no network.

use std::time::{Duration, Instant};

use pocketops::app::{App, Command, Event, UnlockResult};
use pocketops::sources::{Row, Update};
use pocketops_core::config::{Config, Screen};
use pocketops_core::console::keys::Key;
use pocketops_core::model::{AreaStatus, Health};
use pocketops_fb::frame::Frame;
use pocketops_fb::sample;

const CFG: &str = r#"
unlock: pin
sources:
  pve: { type: proxmox, url: https://pve.example.lan:8006, token_id: "ro@pve!t", token_secret: { secret: pve } }
  prom: { type: prometheus, url: https://prom.example.lan }
  am: { type: alertmanager, url: https://am.example.lan }
screens: [home, alerts, proxmox, k8s, portcheck, console]
home:
  rows: [ { label: K3S, source: prom, query: up, of: 3 } ]
k8s:
  rows: [ { label: PODS, source: prom, query: up, warn_above: 0 } ]
console: { device: /dev/ttyUSB0 }
refresh: { every: 30 }
"#;

fn cfg() -> Config {
    Config::from_yaml(CFG).unwrap()
}

fn kinds(cmds: &[Command]) -> Vec<&'static str> {
    cmds.iter()
        .map(|c| match c {
            Command::Unlock(_) => "unlock",
            Command::StartWorkers => "start",
            Command::Lock => "lock",
            Command::RefreshNow => "refresh",
            Command::RunPortcheck => "portcheck",
            Command::OpenConsole => "open-console",
            Command::ConsoleWrite(_) => "write",
            Command::ConsoleBreak => "break",
            Command::Quit => "quit",
            Command::OpenSetup => "open-setup",
            Command::Forgot => "forgot",
            Command::Backlight(true) => "backlight-on",
            Command::Backlight(false) => "backlight-off",
        })
        .collect()
}

fn type_str(app: &mut App, s: &str, now: Instant) -> Vec<Command> {
    s.chars()
        .flat_map(|c| app.on(Event::Key(Key::Char(c)), now))
        .collect()
}

/// An unlocked app at `t0`.
fn running(t0: Instant) -> App {
    let (mut app, first) = App::new(cfg(), t0);
    assert_eq!(first.len(), 0, "locked: nothing starts before unlock");
    type_str(&mut app, "pin", t0);
    assert_eq!(kinds(&app.on(Event::Key(Key::Enter), t0)), ["unlock"]);
    assert_eq!(
        kinds(&app.on(Event::Unlocked(UnlockResult::Ok), t0)),
        ["start"]
    );
    app
}

fn draws(app: &App, now: Instant) {
    let mut f = Frame::new();
    app.draw(&mut f, now, sample::ALERTS_NOW, "14:02").unwrap();
}

#[test]
fn unlock_wrong_then_right() {
    let t0 = Instant::now();
    let (mut app, _) = App::new(cfg(), t0);
    assert_eq!(app.screen(), None);
    type_str(&mut app, "bad", t0);
    let cmds = app.on(Event::Key(Key::Enter), t0);
    let Command::Unlock(_) = &cmds[0] else {
        panic!("unlock")
    };
    draws(&app, t0); // "unlocking..."
    // Keys while unlocking do nothing.
    assert_eq!(app.on(Event::Key(Key::Char('x')), t0).len(), 0);
    assert_eq!(
        kinds(&app.on(Event::Unlocked(UnlockResult::Wrong), t0)).len(),
        0
    );
    assert_eq!(app.screen(), None, "still locked");
    draws(&app, t0);
    let app = running(t0);
    assert_eq!(app.screen(), Some(Screen::Home));
}

#[test]
fn no_unlock_starts_workers_at_once_and_l_does_nothing() {
    // `unlock: none` needs a config without secret references.
    let yaml = CFG
        .replace("unlock: pin", "unlock: none")
        .lines()
        .filter(|l| !l.contains("pve:"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace(
            "[home, alerts, proxmox, k8s, portcheck, console]",
            "[home, alerts, k8s]",
        );
    let (mut app, first) = App::new(Config::from_yaml(&yaml).unwrap(), Instant::now());
    assert_eq!(kinds(&first), ["start"]);
    assert_eq!(app.on(Event::Key(Key::Char('L')), Instant::now()).len(), 0);
    assert_eq!(app.screen(), Some(Screen::Home));
}

#[test]
fn number_keys_route_and_the_console_opens_on_entry() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.on(Event::Key(Key::Char('2')), t0);
    assert_eq!(app.screen(), Some(Screen::Proxmox));
    assert_eq!(app.on(Event::Key(Key::Char('9')), t0).len(), 0);
    assert_eq!(app.screen(), Some(Screen::Proxmox), "no 9th screen");
    assert_eq!(kinds(&app.on(Event::Key(Key::Char('r')), t0)), ["refresh"]);
    assert_eq!(
        kinds(&app.on(Event::Key(Key::Char('5')), t0)),
        ["open-console"]
    );
    assert_eq!(app.screen(), Some(Screen::Console));
    for d in "12345".chars() {
        app.on(Event::Key(Key::Char(d)), t0);
        draws(&app, t0);
    }
}

#[test]
fn data_goes_stale_and_errors_never_read_as_healthy() {
    let t0 = Instant::now();
    let mut app = running(t0);
    let pve = |a: &App, now| {
        a.snapshot(now, sample::ALERTS_NOW)
            .areas
            .into_iter()
            .find(|x| x.label == "PROXMOX")
            .unwrap()
    };
    assert_eq!(pve(&app, t0).summary, "waiting");
    let status = sample::proxmox();
    let healthy = status.area().health;
    app.on(
        Event::Update {
            source: "pve".into(),
            at: t0,
            update: Update::Proxmox(Ok(status)),
        },
        t0,
    );
    assert_eq!(pve(&app, t0 + Duration::from_secs(10)).health, healthy);
    // Older than stale_after (3 x 30 s): stale, with its age.
    let late = pve(&app, t0 + Duration::from_secs(91));
    assert_eq!(late.health, Health::Unknown);
    assert!(
        late.summary.starts_with("stale 1m: no update"),
        "{}",
        late.summary
    );
    // A failed read keeps the last data's metric but marks it stale.
    let err = AreaStatus::new("PROXMOX", Health::Unknown, "?", "auth failed: check token");
    let t1 = t0 + Duration::from_secs(40);
    app.on(
        Event::Update {
            source: "pve".into(),
            at: t1,
            update: Update::Proxmox(Err(err)),
        },
        t1,
    );
    let failed = pve(&app, t1);
    assert_eq!(failed.health, Health::Unknown);
    assert!(failed.summary.contains("auth failed"), "{}", failed.summary);
    app.on(Event::Key(Key::Char('2')), t1);
    draws(&app, t1); // detail screen shows the failure, not old data
}

#[test]
fn rows_land_on_home_and_k8s() {
    let t0 = Instant::now();
    let mut app = running(t0);
    let rows = vec![
        (Row::Home(0), AreaStatus::new("K3S", Health::Ok, "3/3", "")),
        (
            Row::K8s(0),
            AreaStatus::new("PODS", Health::Warn, "2", "above 0"),
        ),
    ];
    app.on(
        Event::Update {
            source: "prom".into(),
            at: t0,
            update: Update::Rows(rows),
        },
        t0,
    );
    let k3s = app
        .snapshot(t0, 0)
        .areas
        .into_iter()
        .find(|a| a.label == "K3S")
        .unwrap();
    assert_eq!((k3s.health, k3s.metric.as_str()), (Health::Ok, "3/3"));
    app.on(Event::Key(Key::Char('3')), t0);
    draws(&app, t0);
}

#[test]
fn portcheck_runs_once_at_a_time() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.on(Event::Key(Key::Char('4')), t0);
    assert_eq!(
        kinds(&app.on(Event::Key(Key::Char('r')), t0)),
        ["portcheck"]
    );
    assert_eq!(
        app.on(Event::Key(Key::Char('r')), t0).len(),
        0,
        "already checking"
    );
    draws(&app, t0);
    app.on(Event::Portcheck(sample::portcheck()), t0);
    assert_eq!(
        kinds(&app.on(Event::Key(Key::Char('r')), t0)),
        ["portcheck"]
    );
    app.on(Event::Key(Key::Down), t0);
    draws(&app, t0);
}

#[test]
fn console_sends_typed_keys_and_ctrl_t_reaches_pocketops() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.on(Event::Key(Key::Char('5')), t0);
    // Not open yet: keys are pocketops keys (r retries).
    assert_eq!(
        kinds(&app.on(Event::Key(Key::Char('r')), t0)),
        ["open-console"]
    );
    app.on(Event::ConsoleOpened, t0);
    app.on(Event::ConsoleBytes(b"login: \x1b[6n".to_vec()), t0);
    let cmds = app.on(Event::Key(Key::Char('r')), t0);
    match &cmds[..] {
        [Command::ConsoleWrite(b)] => assert_eq!(b, b"r"),
        other => panic!("{:?}", kinds(other)),
    }
    // Letters under the Fn arrows are typed, not moves, on an open console.
    match &app.on(Event::Key(Key::Char('f')), t0)[..] {
        [Command::ConsoleWrite(b)] => assert_eq!(b, b"f"),
        other => panic!("{:?}", kinds(other)),
    }
    // `1` goes to the device on the console, not to screen 1.
    assert_eq!(kinds(&app.on(Event::Key(Key::Char('1')), t0)), ["write"]);
    assert_eq!(app.screen(), Some(Screen::Console));
    draws(&app, t0);
    // Ctrl-T b then y: BREAK.
    app.on(Event::Key(Key::Ctrl('t')), t0);
    app.on(Event::Key(Key::Char('b')), t0);
    draws(&app, t0);
    assert_eq!(kinds(&app.on(Event::Key(Key::Char('y')), t0)), ["break"]);
    // Ctrl-T q leaves to the first screen; the session stays open.
    app.on(Event::Key(Key::Ctrl('t')), t0);
    app.on(Event::Key(Key::Char('q')), t0);
    assert_eq!(app.screen(), Some(Screen::Home));
    assert_eq!(
        app.on(Event::Key(Key::Char('5')), t0).len(),
        0,
        "already open"
    );
    // Ctrl-T l locks.
    app.on(Event::Key(Key::Ctrl('t')), t0);
    assert_eq!(kinds(&app.on(Event::Key(Key::Char('l')), t0)), ["lock"]);
    assert_eq!(app.screen(), None);
}

#[test]
fn lock_forgets_everything_shown() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.on(
        Event::Update {
            source: "pve".into(),
            at: t0,
            update: Update::Proxmox(Ok(sample::proxmox())),
        },
        t0,
    );
    app.on(Event::Portcheck(sample::portcheck()), t0);
    assert_eq!(kinds(&app.on(Event::Key(Key::Char('L')), t0)), ["lock"]);
    assert_eq!(app.screen(), None);
    // Updates that arrive late (a worker finishing) are ignored while locked.
    app.on(
        Event::Update {
            source: "pve".into(),
            at: t0,
            update: Update::Proxmox(Ok(sample::proxmox())),
        },
        t0,
    );
    type_str(&mut app, "pin", t0);
    app.on(Event::Key(Key::Enter), t0);
    app.on(Event::Unlocked(UnlockResult::Ok), t0);
    let snap = app.snapshot(t0, 0);
    assert!(
        snap.areas
            .iter()
            .all(|a| a.health == Health::Unknown && a.summary == "waiting"),
        "{snap:?}"
    );
    app.on(Event::Key(Key::Char('4')), t0);
    draws(&app, t0); // PORTCHECK idle again
}

#[test]
fn ctrl_q_quits_everywhere_but_an_open_console() {
    let t0 = Instant::now();
    let (mut locked, _) = App::new(cfg(), t0);
    assert_eq!(kinds(&locked.on(Event::Key(Key::Ctrl('q')), t0)), ["quit"]);
    let mut app = running(t0);
    assert_eq!(kinds(&app.on(Event::Key(Key::Ctrl('q')), t0)), ["quit"]);
    app.on(Event::Key(Key::Char('5')), t0);
    app.on(Event::ConsoleOpened, t0);
    assert_eq!(
        kinds(&app.on(Event::Key(Key::Ctrl('q')), t0)),
        ["write"],
        "XON to the device"
    );
    app.on(Event::Key(Key::Ctrl('t')), t0);
    app.on(Event::Key(Key::Char('q')), t0);
    assert_eq!(kinds(&app.on(Event::Key(Key::Ctrl('q')), t0)), ["quit"]);
}

#[test]
fn home_s_key_requests_setup() {
    let t0 = Instant::now();
    let mut app = running(t0);
    assert_eq!(
        kinds(&app.on(Event::Key(Key::Char('s')), t0)),
        ["open-setup"]
    );
    // Only on HOME: elsewhere `s` does nothing.
    app.on(Event::Key(Key::Char('1')), t0);
    assert!(app.on(Event::Key(Key::Char('s')), t0).is_empty());
    // While locked, `s` is part of the passphrase.
    let (mut locked, _) = App::new(cfg(), t0);
    assert!(locked.on(Event::Key(Key::Char('s')), t0).is_empty());
}

#[test]
fn a_store_missing_secrets_opens_setup_to_repair() {
    let t0 = Instant::now();
    let (mut app, _) = App::new(cfg(), t0);
    type_str(&mut app, "pin", t0);
    app.on(Event::Key(Key::Enter), t0);
    assert_eq!(
        kinds(&app.on(
            Event::Unlocked(UnlockResult::Missing(vec!["pve".into()])),
            t0
        )),
        ["open-setup"]
    );
}

#[test]
fn tab_on_the_unlock_screen_opens_setup() {
    // A forgotten passphrase or a damaged store must not leave the device
    // stuck at the unlock screen: setup offers start over.
    let t0 = Instant::now();
    let (mut app, _) = App::new(cfg(), t0);
    assert_eq!(kinds(&app.on(Event::Key(Key::Tab), t0)), ["forgot"]);
}

#[test]
fn kuma_screen_opens_moves_and_shows_details() {
    const KUMA_CFG: &str = "
unlock: pin
sources:
  kuma: { type: uptime_kuma, url: https://kuma.example.lan, api_key: { secret: kuma } }
screens: [home, kuma]
";
    let t0 = Instant::now();
    let (mut app, _) = App::new(Config::from_yaml(KUMA_CFG).unwrap(), t0);
    type_str(&mut app, "pin", t0);
    app.on(Event::Key(Key::Enter), t0);
    app.on(Event::Unlocked(UnlockResult::Ok), t0);
    app.on(Event::Key(Key::Char('1')), t0);
    assert_eq!(app.screen(), Some(Screen::Kuma));
    draws(&app, t0); // waiting
    app.on(
        Event::Update {
            source: "kuma".into(),
            at: t0,
            update: Update::Kuma(Ok(sample::kuma())),
        },
        t0,
    );
    draws(&app, t0); // list
    for k in [Key::Char('x'), Key::Enter] {
        app.on(Event::Key(k), t0);
    }
    draws(&app, t0); // detail
    app.on(Event::Key(Key::Escape), t0);
    assert_eq!(
        app.screen(),
        Some(Screen::Kuma),
        "Esc goes back to the list"
    );
    draws(&app, t0);
}

// HOME as a launcher (U3). CFG's tiles: Alerts, Proxmox, K8s (in its
// `screens` order), then Portcheck, Console, Setup.

#[test]
fn home_arrows_move_and_enter_opens() {
    let t0 = Instant::now();
    let mut app = running(t0);
    assert_eq!(app.screen(), Some(Screen::Home));
    app.on(Event::Key(Key::Char('c')), t0); // right: Proxmox
    app.on(Event::Key(Key::Enter), t0);
    assert_eq!(app.screen(), Some(Screen::Proxmox));
    draws(&app, t0);
}

#[test]
fn esc_returns_to_home_with_selection() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.on(Event::Key(Key::Char('x')), t0); // down: Portcheck
    app.on(Event::Key(Key::Enter), t0);
    assert_eq!(app.screen(), Some(Screen::Portcheck));
    app.on(Event::Key(Key::Escape), t0);
    assert_eq!(app.screen(), Some(Screen::Home));
    draws(&app, t0);
    app.on(Event::Key(Key::Enter), t0);
    assert_eq!(
        app.screen(),
        Some(Screen::Portcheck),
        "the selection was kept"
    );
}

#[test]
fn number_key_opens_tile() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.on(Event::Key(Key::Char('3')), t0);
    assert_eq!(app.screen(), Some(Screen::K8s));
    app.on(Event::Key(Key::Char('9')), t0); // no ninth tile: nothing
    assert_eq!(app.screen(), Some(Screen::K8s));
}

#[test]
fn setup_tile_opens_setup() {
    let t0 = Instant::now();
    let mut app = running(t0);
    assert_eq!(
        kinds(&app.on(Event::Key(Key::Char('6')), t0)),
        ["open-setup"]
    );
    let mut app = running(t0);
    for k in [Key::Char('x'), Key::Char('c'), Key::Char('c')] {
        app.on(Event::Key(k), t0);
    }
    assert_eq!(kinds(&app.on(Event::Key(Key::Enter), t0)), ["open-setup"]);
}

#[test]
fn v_does_nothing() {
    let t0 = Instant::now();
    let mut app = running(t0);
    assert!(app.on(Event::Key(Key::Char('v')), t0).is_empty());
    assert_eq!(app.screen(), Some(Screen::Home));
}

#[test]
fn stale_source_badge_is_grey() {
    use pocketops_core::launcher::{Badge, Tile};
    let t0 = Instant::now();
    let mut app = running(t0);
    let tile = Tile::Screen(Screen::Proxmox);
    assert_eq!(
        app.badge(tile, t0, 0),
        Some(Badge {
            health: Health::Unknown,
            count: None
        }),
        "waiting: grey"
    );
    app.on(
        Event::Update {
            source: "pve".into(),
            at: t0,
            update: Update::Proxmox(Ok(sample::proxmox_healthy())),
        },
        t0,
    );
    assert_eq!(app.badge(tile, t0, 0).map(|b| b.health), Some(Health::Ok));
    // Past stale_after (3 x 30 s): never green.
    let late = t0 + Duration::from_secs(91);
    assert_eq!(
        app.badge(tile, late, 0),
        Some(Badge {
            health: Health::Unknown,
            count: None
        })
    );
}

#[test]
fn kuma_badge_counts_problems() {
    use pocketops_core::launcher::{Badge, Tile};
    let cfg = "unlock: none\nsources:\n  kuma: { type: uptime_kuma, url: https://kuma.lan, api_key: { secret: kuma } }\n";
    let t0 = Instant::now();
    let (mut app, _) = App::new(Config::from_yaml(&cfg.replace("none", "pin")).unwrap(), t0);
    type_str(&mut app, "pin", t0);
    app.on(Event::Key(Key::Enter), t0);
    app.on(Event::Unlocked(UnlockResult::Ok), t0);
    app.on(
        Event::Update {
            source: "kuma".into(),
            at: t0,
            update: Update::Kuma(Ok(sample::kuma())),
        },
        t0,
    );
    // One down, one pending, one certificate expiring.
    assert_eq!(
        app.badge(Tile::Screen(Screen::Kuma), t0, 0),
        Some(Badge {
            health: Health::Crit,
            count: Some(3)
        })
    );
    assert_eq!(app.badge(Tile::Setup, t0, 0), None);
    assert_eq!(
        app.badge(Tile::Screen(Screen::Portcheck), t0, 0),
        None,
        "no check yet"
    );
    draws(&app, t0);
}

// ---------------------------------------------------------------------------
// Idle: screen off after the launcher's timeout, lock after idle.lock_after
// ---------------------------------------------------------------------------

const S30: Option<Duration> = Some(Duration::from_secs(30));
const NOTHING: [&str; 0] = [];

fn tick(app: &mut App, at: Instant) -> Vec<&'static str> {
    kinds(&app.on(Event::Tick, at))
}

#[test]
fn screen_turns_off_after_dark_time_once() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.set_screen_off_after(S30);
    assert_eq!(tick(&mut app, t0 + Duration::from_secs(29)), NOTHING);
    assert_eq!(
        tick(&mut app, t0 + Duration::from_secs(30)),
        ["backlight-off"]
    );
    assert!(!app.screen_on());
    assert_eq!(tick(&mut app, t0 + Duration::from_secs(31)), NOTHING);
}

#[test]
fn waking_key_only_wakes_while_running() {
    for key in [
        Key::Ctrl('q'),
        Key::Char('l'),
        Key::Char('1'),
        Key::Char('s'),
    ] {
        let t0 = Instant::now();
        let mut app = running(t0);
        app.set_screen_off_after(S30);
        let off = t0 + Duration::from_secs(30);
        tick(&mut app, off);
        assert_eq!(
            kinds(&app.on(Event::Key(key), off)),
            ["backlight-on"],
            "{key:?}"
        );
        assert!(app.screen_on());
        assert_eq!(app.screen(), Some(Screen::Home), "{key:?} was acted on");
    }
}

#[test]
fn waking_key_only_wakes_while_locked() {
    use secrecy::ExposeSecret;
    let t0 = Instant::now();
    let (mut app, _) = App::new(cfg(), t0);
    app.set_screen_off_after(S30);
    let off = t0 + Duration::from_secs(30);
    assert_eq!(tick(&mut app, off), ["backlight-off"]);
    // Tab would open setup, a digit would be typed into the PIN.
    assert_eq!(kinds(&app.on(Event::Key(Key::Tab), off)), ["backlight-on"]);
    tick(&mut app, off + Duration::from_secs(30));
    assert_eq!(
        kinds(&app.on(Event::Key(Key::Char('9')), off + Duration::from_secs(30))),
        ["backlight-on"]
    );
    let at = off + Duration::from_secs(31);
    type_str(&mut app, "pin", at);
    let cmds = app.on(Event::Key(Key::Enter), at);
    match cmds.as_slice() {
        [Command::Unlock(p)] => assert_eq!(p.expose_secret(), "pin"),
        other => panic!("expected one unlock, got {:?}", kinds(other)),
    }
}

#[test]
fn keys_reset_the_idle_clock_and_updates_do_not() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.set_screen_off_after(S30);
    let t20 = t0 + Duration::from_secs(20);
    app.on(Event::Key(Key::Char('v')), t20);
    assert_eq!(tick(&mut app, t0 + Duration::from_secs(45)), NOTHING);
    app.on(
        Event::Update {
            source: "am".into(),
            at: t0 + Duration::from_secs(46),
            update: Update::Alertmanager(Ok(sample::alerts())),
        },
        t0 + Duration::from_secs(46),
    );
    assert_eq!(
        tick(&mut app, t20 + Duration::from_secs(30)),
        ["backlight-off"]
    );
}

#[test]
fn locks_after_lock_after() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.set_screen_off_after(S30);
    tick(&mut app, t0 + Duration::from_secs(30));
    assert_eq!(tick(&mut app, t0 + Duration::from_secs(599)), NOTHING);
    assert_eq!(tick(&mut app, t0 + Duration::from_mins(10)), ["lock"]);
    assert_eq!(app.screen(), None, "locked");
    assert!(!app.screen_on(), "stays off");
    assert_eq!(tick(&mut app, t0 + Duration::from_secs(700)), NOTHING);
}

#[test]
fn lock_before_dark_time_then_screen_off_on_the_unlock_screen() {
    let t0 = Instant::now();
    let mut app = running(t0);
    app.set_screen_off_after(Some(Duration::from_mins(15)));
    assert_eq!(tick(&mut app, t0 + Duration::from_mins(10)), ["lock"]);
    assert!(app.screen_on());
    assert_eq!(
        tick(&mut app, t0 + Duration::from_mins(15)),
        ["backlight-off"]
    );
}

#[test]
fn never_settings_do_nothing() {
    let t0 = Instant::now();
    let (mut app, _) = App::new(
        Config::from_yaml(&format!("{CFG}idle: {{ lock_after: 0 }}\n")).unwrap(),
        t0,
    );
    type_str(&mut app, "pin", t0);
    app.on(Event::Key(Key::Enter), t0);
    app.on(Event::Unlocked(UnlockResult::Ok), t0);
    app.set_screen_off_after(None);
    assert_eq!(tick(&mut app, t0 + Duration::from_hours(24)), NOTHING);
    assert!(app.screen_on());
}

#[test]
fn unlock_none_never_locks_but_the_screen_goes_off() {
    let t0 = Instant::now();
    let yaml = "unlock: none\nsources: {}\nscreens: [home]\n";
    let (mut app, _) = App::new(Config::from_yaml(yaml).unwrap(), t0);
    app.set_screen_off_after(S30);
    assert_eq!(
        tick(&mut app, t0 + Duration::from_secs(30)),
        ["backlight-off"]
    );
    assert_eq!(tick(&mut app, t0 + Duration::from_hours(1)), NOTHING);
    assert_eq!(app.screen(), Some(Screen::Home));
}
