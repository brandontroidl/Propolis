//! A collector has stopped reporting.
//!
//! On a control plane fed by collectors (`docs/operations/split-deployment.md`), a collector that
//! dies, loses its route, or whose shipper stops leaves no error here: the gateway has nothing to
//! receive, intake has nothing to read, and the ledger simply stops growing for that site. Every
//! sensor writes a `sensor_stats` line each minute, whether or not it saw an attacker
//! ([`sensor_framework::handoff::STATS_INTERVAL`]), so the newest such line of a collector's
//! sensors is how long the site has been silent. `sensor-down` only sees sensors on this node.
//!
//! A collector pages when its newest line is older than [`SILENT_AFTER`], and recovers on its next
//! line. A collector never heard from has no row and is not seen; one that is decommissioned keeps
//! its rows and pages until they are deleted (`docs/operations/split-deployment.md`).

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use fleet::stats::{CollectorAge, SensorStatsRow, collector_ages};

use crate::ops_alert::condition::{Condition, MonitorCtx, Outcome};
use crate::ops_alert::config::OpsAlertConfig;
use crate::ops_alert::dispatch::Severity;

/// Ten missed sensor reports: more than a shipper's batching and a spool's catch-up can account
/// for, so a flapping link does not page, while a site that is down is known within a quarter of
/// an hour.
pub const SILENT_AFTER: Duration =
    Duration::from_secs(fleet::stats::COLLECTOR_SILENT_AFTER_SECS as u64);

/// Collectors named in a page; the rest are counted.
const NAMED: usize = 5;

/// `5 m`, `3 h 20 m`, `2 d 4 h`: coarse on purpose, for a page a person reads.
fn human(secs: i64) -> String {
    let (m, h, d) = (secs / 60, secs / 3600, secs / 86_400);
    match secs {
        s if s < 3600 => format!("{m} m"),
        s if s < 86_400 => format!("{h} h {} m", (s % 3600) / 60),
        _ => format!("{d} d {} h", (secs % 86_400) / 3600),
    }
}

/// The condition's outcome for the stored rows, split from the query so it is tested without a
/// database. Critical when every collector is silent (the shared path, the gateway or the control
/// plane's own network, is the likelier fault), Warning when some still report.
pub fn eval_collector_silent(rows: &[SensorStatsRow], now: DateTime<Utc>) -> Outcome {
    let ages = collector_ages(rows, now);
    let silent_after = SILENT_AFTER.as_secs() as i64;
    let mut silent: Vec<&CollectorAge> =
        ages.iter().filter(|a| a.age_secs > silent_after).collect();
    if silent.is_empty() {
        return Outcome::Ok;
    }
    silent.sort_by(|a, b| {
        b.age_secs
            .cmp(&a.age_secs)
            .then(a.collector.cmp(&b.collector))
    });
    let mut detail = silent
        .iter()
        .take(NAMED)
        .map(|a| format!("{} (silent {})", a.collector, human(a.age_secs)))
        .collect::<Vec<_>>()
        .join(", ");
    if silent.len() > NAMED {
        detail.push_str(&format!(" and {} more", silent.len() - NAMED));
    }
    let severity = if silent.len() == ages.len() {
        Severity::Critical
    } else {
        Severity::Warning
    };
    Outcome::Firing {
        severity,
        detail: format!(
            "{} of {} collectors have sent no sensor report for over {}: {detail}",
            silent.len(),
            ages.len(),
            human(silent_after),
        ),
    }
}

pub struct CollectorSilent;

#[async_trait]
impl Condition for CollectorSilent {
    fn id(&self) -> &'static str {
        "collector-silent"
    }
    fn for_dur(&self, _cfg: &OpsAlertConfig) -> Duration {
        // The threshold is already ten minutes of silence.
        Duration::ZERO
    }
    async fn evaluate(&self, ctx: &MonitorCtx) -> Outcome {
        match fleet::stats::read_all(&ctx.pool).await {
            Ok(rows) => eval_collector_silent(&rows, Utc::now()),
            Err(e) => Outcome::Unknown {
                why: format!("sensor_stats unreadable: {e}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn row(key: &str, reported: &str) -> SensorStatsRow {
        SensorStatsRow {
            sensor: key.into(),
            reported_at: at(reported),
            received_at: at(reported),
            uptime_secs: 0,
            is_final: false,
            dropped: 0,
            spool_refused: 0,
            truncated: 0,
            refused: 0,
            budget_current: 0,
            budget_high_water: 0,
            budget_refused: 0,
        }
    }

    const NOW: &str = "2026-12-09T12:00:00Z";

    #[test]
    fn no_collectors_and_fresh_collectors_are_healthy() {
        assert_eq!(eval_collector_silent(&[], at(NOW)), Outcome::Ok);
        let rows = [
            row("dallas/ssh", "2026-12-09T11:59:30Z"),
            row("ssh", "2026-12-09T01:00:00Z"), // a local sensor is not a collector
        ];
        assert_eq!(eval_collector_silent(&rows, at(NOW)), Outcome::Ok);
    }

    #[test]
    fn exactly_ten_minutes_is_not_silent_and_one_second_more_is() {
        let edge = [row("dallas/ssh", "2026-12-09T11:50:00Z")];
        assert_eq!(eval_collector_silent(&edge, at(NOW)), Outcome::Ok);
        let over = [row("dallas/ssh", "2026-12-09T11:49:59Z")];
        assert!(matches!(
            eval_collector_silent(&over, at(NOW)),
            Outcome::Firing { .. }
        ));
    }

    #[test]
    fn one_live_sensor_keeps_its_collector_reporting() {
        let rows = [
            row("dallas/ssh", "2026-12-09T08:00:00Z"),
            row("dallas/telnet", "2026-12-09T11:59:00Z"),
        ];
        assert_eq!(eval_collector_silent(&rows, at(NOW)), Outcome::Ok);
    }

    #[test]
    fn some_silent_is_a_warning_and_names_only_the_silent_one() {
        let rows = [
            row("dallas/ssh", "2026-12-09T11:59:00Z"),
            row("sao-paulo/ssh", "2026-12-09T09:40:00Z"),
        ];
        match eval_collector_silent(&rows, at(NOW)) {
            Outcome::Firing { severity, detail } => {
                assert_eq!(severity, Severity::Warning);
                assert!(detail.contains("sao-paulo (silent 2 h 20 m)"), "{detail}");
                assert!(detail.starts_with("1 of 2 collectors"), "{detail}");
                assert!(!detail.contains("dallas"), "{detail}");
            }
            other => panic!("expected Firing, got {other:?}"),
        }
    }

    #[test]
    fn every_collector_silent_is_critical() {
        let rows = [
            row("dallas/ssh", "2026-12-09T10:00:00Z"),
            row("miami/ssh", "2026-12-09T10:30:00Z"),
        ];
        match eval_collector_silent(&rows, at(NOW)) {
            Outcome::Firing { severity, detail } => {
                assert_eq!(severity, Severity::Critical);
                assert!(detail.starts_with("2 of 2 collectors"), "{detail}");
            }
            other => panic!("expected Firing, got {other:?}"),
        }
    }

    #[test]
    fn a_long_list_names_five_longest_silent_first_and_counts_the_rest() {
        let rows: Vec<_> = (0..7)
            .map(|i| row(&format!("c{i}/ssh"), &format!("2026-12-09T0{i}:00:00Z")))
            .chain([row("live/ssh", "2026-12-09T11:59:30Z")])
            .collect();
        match eval_collector_silent(&rows, at(NOW)) {
            Outcome::Firing { detail, .. } => {
                assert!(detail.starts_with("7 of 8 collectors"), "{detail}");
                assert!(detail.contains("c0 (silent 12 h 0 m)"), "{detail}");
                assert!(detail.ends_with("and 2 more"), "{detail}");
                assert!(!detail.contains("c6"), "{detail}");
            }
            other => panic!("expected Firing, got {other:?}"),
        }
    }

    #[test]
    fn durations_read_coarsely() {
        assert_eq!(human(601), "10 m");
        assert_eq!(human(3 * 3600 + 20 * 60), "3 h 20 m");
        assert_eq!(human(2 * 86_400 + 4 * 3600), "2 d 4 h");
    }
}
