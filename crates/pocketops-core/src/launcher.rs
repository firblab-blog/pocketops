//! HOME as a launcher: which tiles there are, their badges, the summary
//! line and moving the selection around the grid. Pure logic; the device
//! frontend draws it and the app routes the keys.

use crate::config::{Config, Screen, Source};
use crate::model::Health;

/// One tile on HOME.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tile {
    /// Opens a screen.
    Screen(Screen),
    /// Starts setup.
    Setup,
}

/// A tile's health badge: a dot, or a pill with a count of problem items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Badge {
    /// Colour.
    pub health: Health,
    /// Problem items, shown in a pill when the health is Warn or Crit.
    pub count: Option<u32>,
}

/// Whether a source feeds a screen.
type Feeds = fn(&Source) -> bool;

/// Source screens in their default order, with the source kind each needs.
const SOURCE_SCREENS: [(Screen, Feeds); 4] = [
    (Screen::Proxmox, |s| matches!(s, Source::Proxmox(_))),
    (Screen::Kuma, |s| matches!(s, Source::UptimeKuma(_))),
    (Screen::Alerts, |s| matches!(s, Source::Alertmanager(_))),
    (Screen::K8s, |s| matches!(s, Source::Prometheus(_))),
];

/// HOME's tiles: one per screen the configured sources feed (Proxmox,
/// Kuma, Alerts for Alertmanager, K8s for Prometheus), then Portcheck,
/// Console (with a `console` device) and Setup. The config's `screens`
/// list only orders the source tiles it names (they come first, in its
/// order); it never hides one, and `home` or a screen without a source in
/// it is ignored.
#[must_use]
pub fn tiles(cfg: &Config) -> Vec<Tile> {
    let fed: Vec<Screen> = SOURCE_SCREENS
        .iter()
        .filter(|(_, needs)| cfg.sources.values().any(needs))
        .map(|(screen, _)| *screen)
        .collect();
    let mut out: Vec<Tile> = Vec::new();
    for s in cfg.screens.iter().chain(fed.iter()) {
        if fed.contains(s) && !out.contains(&Tile::Screen(*s)) {
            out.push(Tile::Screen(*s));
        }
    }
    out.push(Tile::Screen(Screen::Portcheck));
    if cfg.console.is_some() {
        out.push(Tile::Screen(Screen::Console));
    }
    out.push(Tile::Setup);
    out
}

/// The summary line above the grid: its dot's health and text. Problems
/// lead ("N need attention: …", critical before warning, tile order within
/// each); with none, unknown sources are named ("N unknown: …"), so it
/// never says "All good" while a source can't be read.
#[must_use]
pub fn summary(items: &[(&str, Option<Badge>)]) -> (Health, String) {
    let named = |h: Health| -> Vec<&str> {
        items
            .iter()
            .filter(|(_, b)| b.is_some_and(|b| b.health == h))
            .map(|(label, _)| *label)
            .collect()
    };
    let (crit, warn, unknown) = (
        named(Health::Crit),
        named(Health::Warn),
        named(Health::Unknown),
    );
    let problems: Vec<&str> = crit.iter().chain(warn.iter()).copied().collect();
    if !problems.is_empty() {
        let health = if crit.is_empty() {
            Health::Warn
        } else {
            Health::Crit
        };
        let verb = if problems.len() == 1 { "needs" } else { "need" };
        return (
            health,
            format!(
                "{} {verb} attention: {}",
                problems.len(),
                problems.join(", ")
            ),
        );
    }
    if !unknown.is_empty() {
        return (
            Health::Unknown,
            format!("{} unknown: {}", unknown.len(), unknown.join(", ")),
        );
    }
    (Health::Ok, "All good".to_owned())
}

/// A direction for moving the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Previous tile, in reading order (across rows and pages).
    Left,
    /// Next tile, in reading order.
    Right,
    /// The tile one row up.
    Up,
    /// The tile one row down.
    Down,
}

/// The selection on a grid of `len` tiles, [`COLS`] wide, [`PER_PAGE`] to
/// a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grid {
    len: usize,
    selected: usize,
}

/// Tiles per row.
pub const COLS: usize = 3;
/// Tiles per page (3×2).
pub const PER_PAGE: usize = 6;

impl Grid {
    /// A grid of `len` tiles with `selected` clamped to the last one (the
    /// config may have changed since the selection was remembered).
    #[must_use]
    pub fn new(len: usize, selected: usize) -> Self {
        Self {
            len,
            selected: selected.min(len.saturating_sub(1)),
        }
    }

    /// Move; movement stops at the first and last tile (no wrap), and a
    /// row move that would pass an end doesn't move.
    #[must_use]
    pub fn step(self, d: Dir) -> Self {
        let last = self.len.saturating_sub(1);
        let selected = match d {
            Dir::Left => self.selected.saturating_sub(1),
            Dir::Right => (self.selected + 1).min(last),
            Dir::Up => self.selected.checked_sub(COLS).unwrap_or(self.selected),
            Dir::Down => Some(self.selected + COLS)
                .filter(|n| *n <= last)
                .unwrap_or(self.selected),
        };
        Self { selected, ..self }
    }

    /// The selected tile.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// The page the selection is on.
    #[must_use]
    pub fn page(&self) -> usize {
        self.selected / PER_PAGE
    }

    /// How many pages (at least 1).
    #[must_use]
    pub fn pages(&self) -> usize {
        self.len.div_ceil(PER_PAGE).max(1)
    }

    /// How many tiles.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no tiles.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Screen};
    use crate::model::Health;

    const PVE: &str = "  pve: { type: proxmox, url: https://pve.lan:8006, token_id: \"ro@pve!t\", token_secret: { secret: pve } }\n";
    const KUMA: &str =
        "  kuma: { type: uptime_kuma, url: https://kuma.lan, api_key: { secret: kuma } }\n";
    const AM: &str = "  am: { type: alertmanager, url: https://am.lan }\n";
    const PROM: &str = "  prom: { type: prometheus, url: https://prom.lan }\n";

    fn cfg(sources: &str, screens: &str, console: bool) -> Config {
        let console = if console {
            "console: { device: /dev/ttyUSB0 }\n"
        } else {
            ""
        };
        let unlock = if sources.contains("secret") {
            "pin"
        } else {
            "none"
        };
        let sources = if sources.is_empty() {
            " {}\n".to_owned()
        } else {
            format!("\n{sources}")
        };
        Config::from_yaml(&format!(
            "unlock: {unlock}\nsources:{sources}screens: [{screens}]\n{console}"
        ))
        .unwrap()
    }

    #[test]
    fn tiles_default_order() {
        let c = cfg(&[PVE, KUMA, AM, PROM].concat(), "home", true);
        assert_eq!(
            tiles(&c),
            [
                Tile::Screen(Screen::Proxmox),
                Tile::Screen(Screen::Kuma),
                Tile::Screen(Screen::Alerts),
                Tile::Screen(Screen::K8s),
                Tile::Screen(Screen::Portcheck),
                Tile::Screen(Screen::Console),
                Tile::Setup,
            ]
        );
    }

    #[test]
    fn tiles_without_sources() {
        assert_eq!(
            tiles(&cfg("", "home", false)),
            [Tile::Screen(Screen::Portcheck), Tile::Setup]
        );
    }

    #[test]
    fn screens_list_orders_but_never_hides() {
        let c = cfg(&[PVE, PROM].concat(), "home, k8s", false);
        assert_eq!(
            &tiles(&c)[..2],
            [Tile::Screen(Screen::K8s), Tile::Screen(Screen::Proxmox)]
        );
    }

    #[test]
    fn alerts_needs_alertmanager() {
        let t = tiles(&cfg(KUMA, "home", false));
        assert!(t.contains(&Tile::Screen(Screen::Kuma)));
        assert!(!t.contains(&Tile::Screen(Screen::Alerts)));
    }

    #[allow(clippy::unnecessary_wraps)] // the shape summary() takes
    fn b(health: Health, count: Option<u32>) -> Option<Badge> {
        Some(Badge { health, count })
    }

    #[test]
    fn summary_all_good() {
        let items = [("Proxmox", b(Health::Ok, None)), ("Portcheck", None)];
        assert_eq!(summary(&items), (Health::Ok, "All good".to_owned()));
    }

    #[test]
    fn summary_never_says_all_good_while_a_source_is_unknown() {
        let items = [
            ("Proxmox", b(Health::Ok, None)),
            ("Kuma", b(Health::Unknown, None)),
        ];
        assert_eq!(
            summary(&items),
            (Health::Unknown, "1 unknown: Kuma".to_owned())
        );
        // Problems still lead when there are any.
        let items = [
            ("Kuma", b(Health::Unknown, None)),
            ("Alerts", b(Health::Warn, Some(1))),
        ];
        assert_eq!(
            summary(&items),
            (Health::Warn, "1 needs attention: Alerts".to_owned())
        );
    }

    #[test]
    fn summary_lists_crit_first() {
        let items = [
            ("Alerts", b(Health::Warn, Some(2))),
            ("Proxmox", b(Health::Ok, None)),
            ("Kuma", b(Health::Crit, Some(1))),
        ];
        assert_eq!(
            summary(&items),
            (Health::Crit, "2 need attention: Kuma, Alerts".to_owned())
        );
        let one = [("Kuma", b(Health::Warn, Some(1)))];
        assert_eq!(summary(&one).1, "1 needs attention: Kuma");
    }

    #[test]
    fn grid_moves_and_stops() {
        let g = Grid::new(7, 5);
        let right = g.step(Dir::Right);
        assert_eq!((right.selected(), right.page()), (6, 1));
        assert_eq!(
            right.step(Dir::Right).selected(),
            6,
            "stops at the last tile"
        );
        assert_eq!(
            Grid::new(7, 4).step(Dir::Down).selected(),
            4,
            "nothing below on this page's column"
        );
        assert_eq!(Grid::new(7, 6).step(Dir::Up).selected(), 3);
        assert_eq!(Grid::new(7, 0).step(Dir::Left).selected(), 0);
        assert_eq!(Grid::new(7, 1).step(Dir::Down).selected(), 4);
        assert_eq!(Grid::new(7, 0).pages(), 2);
        assert_eq!(Grid::new(6, 0).pages(), 1);
    }

    #[test]
    fn grid_clamps_selection() {
        assert_eq!(Grid::new(2, 5).selected(), 1);
        assert_eq!(Grid::new(0, 3).selected(), 0);
    }
}
