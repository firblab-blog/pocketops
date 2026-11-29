//! Normalized state that frontends render.
//!
//! Adapters turn API responses into these types; frontends only ever draw a
//! [`Snapshot`] and never talk to the network. Keeping this boundary means a
//! screen can be tested by handing it a hand-built snapshot, and every HOME
//! layout works from the same data.

use std::time::Duration;

/// How healthy something is. Drives colour on every screen.
///
/// The ordering is by urgency: `Ok < Warn < Unknown < Crit`. `Unknown` is
/// always a problem (missing data never reads as healthy) and outranks a
/// warning, but a confirmed outage is more urgent than a stale source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Health {
    /// Everything expected is up.
    Ok,
    /// Degraded but working (for example one of three nodes down).
    Warn,
    /// No fresh data: the source is unreachable or the data is stale.
    Unknown,
    /// Down or firing a critical alert.
    Crit,
}

impl Health {
    /// Short upper-case name, for example `CRIT`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Crit => "CRIT",
            Self::Unknown => "STALE",
        }
    }
}

/// The state of one area of the lab (Proxmox, Uptime Kuma, alerts, …).
///
/// Fields go from shortest to longest so each layout can pick what fits:
/// tiles show `metric` large, lists show `metric` + `summary`, the detail
/// panel shows everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaStatus {
    /// Short label, at most about 7 characters, for example `PROXMOX`.
    pub label: String,
    /// Health of the area.
    pub health: Health,
    /// The one number that matters, very short, for example `4/4` or `2`.
    pub metric: String,
    /// A short phrase, for example `cpu 31%` or `nas down`.
    pub summary: String,
    /// Extra lines for the detail view (which host, URL, …), most important
    /// first.
    pub details: Vec<String>,
    /// How long the area has been in its current health state, when known.
    pub since: Option<Duration>,
}

impl AreaStatus {
    /// Build an area with no details or duration.
    pub fn new(
        label: impl Into<String>,
        health: Health,
        metric: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            label: label.into(),
            health,
            metric: metric.into(),
            summary: summary.into(),
            details: Vec::new(),
            since: None,
        }
    }

    /// Add detail lines.
    #[must_use]
    pub fn with_details<I, S>(mut self, details: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.details = details.into_iter().map(Into::into).collect();
        self
    }

    /// Set how long the area has been in its current state.
    #[must_use]
    pub const fn with_since(mut self, since: Duration) -> Self {
        self.since = Some(since);
        self
    }

    /// `metric` and `summary` joined for one-line layouts.
    #[must_use]
    pub fn line(&self) -> String {
        match (self.metric.is_empty(), self.summary.is_empty()) {
            (true, _) => self.summary.clone(),
            (false, true) => self.metric.clone(),
            (false, false) => format!("{}  {}", self.metric, self.summary),
        }
    }
}

/// Everything the frontends need to draw, at one point in time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Areas in configured display order.
    pub areas: Vec<AreaStatus>,
}

impl Snapshot {
    /// The worst health across all areas (`None` when there are none).
    #[must_use]
    pub fn overall(&self) -> Option<Health> {
        self.areas.iter().map(|a| a.health).max()
    }

    /// Areas that are not `Ok`, most urgent first. Areas with equal health
    /// keep their configured order.
    #[must_use]
    pub fn problems(&self) -> Vec<&AreaStatus> {
        let mut p: Vec<&AreaStatus> = self
            .areas
            .iter()
            .filter(|a| a.health != Health::Ok)
            .collect();
        p.sort_by_key(|a| std::cmp::Reverse(a.health));
        p
    }

    /// Areas that are `Ok`, in configured order.
    pub fn healthy(&self) -> impl Iterator<Item = &AreaStatus> {
        self.areas.iter().filter(|a| a.health == Health::Ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(label: &str, h: Health) -> AreaStatus {
        AreaStatus::new(label, h, "", "")
    }

    #[test]
    fn overall_is_most_urgent_area_unknown_beats_warn_crit_beats_all() {
        let mut s = Snapshot {
            areas: vec![area("A", Health::Ok), area("B", Health::Warn)],
        };
        assert_eq!(s.overall(), Some(Health::Warn));
        s.areas.push(area("D", Health::Unknown));
        assert_eq!(s.overall(), Some(Health::Unknown));
        s.areas.push(area("C", Health::Crit));
        assert_eq!(s.overall(), Some(Health::Crit));
        assert_eq!(Snapshot::default().overall(), None);
    }

    #[test]
    fn problems_are_most_urgent_first_and_stable_within_a_level() {
        let s = Snapshot {
            areas: vec![
                area("W1", Health::Warn),
                area("OK", Health::Ok),
                area("C", Health::Crit),
                area("W2", Health::Warn),
                area("U", Health::Unknown),
            ],
        };
        let labels: Vec<&str> = s.problems().iter().map(|a| a.label.as_str()).collect();
        assert_eq!(labels, ["C", "U", "W1", "W2"]);
        assert_eq!(s.healthy().count(), 1);
    }

    #[test]
    fn line_joins_metric_and_summary() {
        assert_eq!(
            AreaStatus::new("P", Health::Ok, "4/4", "cpu 31%").line(),
            "4/4  cpu 31%"
        );
        assert_eq!(AreaStatus::new("P", Health::Ok, "4/4", "").line(), "4/4");
        assert_eq!(AreaStatus::new("P", Health::Ok, "", "down").line(), "down");
    }
}
