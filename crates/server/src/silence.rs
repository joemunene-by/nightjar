use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use nightjar_detect::{Alert, Severity};
use rusqlite::params;

use crate::store::Store;

pub const RULE: &str = "agent-silent";

/// Agents check in every few seconds even when idle, so a host that has been quiet for `after`
/// is down, cut off, or has had its agent stopped. One alert per silence: a host is alerted again
/// only after it has reported since its last silence alert.
pub fn check(store: &Store, now: DateTime<Utc>, after: Duration) -> Result<Vec<i64>> {
    let rows: Vec<(String, String, Option<String>)> = {
        let mut q = store.db().prepare(
            "SELECT h.name, h.last_seen,
                    (SELECT MAX(a.time) FROM alerts a WHERE a.host = h.name AND a.rule = ?1)
             FROM hosts h",
        )?;
        q.query_map(params![RULE], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?
    };
    let mut raised = Vec::new();
    for (host, last_seen, last_alert) in rows {
        let Ok(seen) = DateTime::parse_from_rfc3339(&last_seen).map(|t| t.with_timezone(&Utc)) else { continue };
        if now - seen < after {
            continue;
        }
        if last_alert.and_then(|t| DateTime::parse_from_rfc3339(&t).ok()).is_some_and(|t| t >= seen) {
            continue;
        }
        let mins = (now - seen).num_minutes();
        let alert = Alert {
            rule: RULE.into(),
            title: "Agent stopped reporting".into(),
            severity: Severity::Medium,
            tactic: "defense-evasion".into(),
            techniques: vec!["T1562.001".into()],
            host: host.clone(),
            time: now,
            process: String::new(),
            events: vec![],
            summary: format!(
                "{host} has not contacted the server for {mins} minute{} (last seen {}). The machine may be off or offline, or someone may have stopped or frozen the agent.",
                if mins == 1 { "" } else { "s" },
                seen.format("%Y-%m-%d %H:%M:%S UTC")
            ),
        };
        tracing::warn!(host = %host, minutes = mins, "{}", alert.summary);
        raised.push(store.insert_alert(&alert)?);
    }
    Ok(raised)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testkit::Script;

    fn store_with_host() -> Store {
        let mut s = Store::memory().unwrap();
        let mut sc = Script::new("lab");
        let init = crate::store::testkit::proc(1, 1, "/sbin/launchd", None);
        sc.spawn(&init, 100, "/bin/sh", &[]);
        s.ingest(&sc.batch("s1")).unwrap();
        s
    }

    fn set_last_seen(s: &Store, t: DateTime<Utc>) {
        s.db().execute("UPDATE hosts SET last_seen = ?1", params![t.to_rfc3339()]).unwrap();
    }

    #[test]
    fn a_reporting_host_raises_nothing() {
        let s = store_with_host();
        assert!(check(&s, Utc::now(), Duration::minutes(5)).unwrap().is_empty());
    }

    #[test]
    fn a_silent_host_raises_one_alert_per_silence() {
        let s = store_with_host();
        let t0 = Utc::now();
        set_last_seen(&s, t0);
        let later = t0 + Duration::minutes(6);
        assert_eq!(check(&s, later, Duration::minutes(5)).unwrap().len(), 1);
        assert!(check(&s, later + Duration::minutes(30), Duration::minutes(5)).unwrap().is_empty());

        let a = &s.alerts(Some("lab"), None, 10).unwrap()[0];
        assert_eq!((a.rule.as_str(), a.process.as_str(), a.events.len()), (RULE, "", 0));
        assert!(a.summary.contains("for 6 minutes"), "{}", a.summary);

        set_last_seen(&s, later + Duration::minutes(40));
        assert!(check(&s, later + Duration::minutes(41), Duration::minutes(5)).unwrap().is_empty());
        assert_eq!(check(&s, later + Duration::minutes(50), Duration::minutes(5)).unwrap().len(), 1);
    }
}
