//! Event retention, incremental vacuum and storage statistics.

use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde::Serialize;

const TABLES: [&str; 5] = ["hosts", "events", "processes", "alerts", "actions"];

#[derive(Debug, Clone)]
pub struct Policy {
    pub max_age: chrono::Duration,
    /// Rows per DELETE. Each batch is one statement and commits on its own, so ingest waits
    /// at most one batch for the write lock.
    pub batch_rows: usize,
    /// Sleep between batches so a waiting ingest gets the lock before the next batch.
    pub pause: Duration,
    /// Free pages handed back to the OS per pass when auto_vacuum is INCREMENTAL.
    pub vacuum_pages: u32,
}

impl Policy {
    pub fn days(days: u32) -> Self {
        Self { max_age: chrono::Duration::days(days.into()), batch_rows: 2000, pause: Duration::from_millis(10), vacuum_pages: 2000 }
    }

    /// Same format the store writes (`to_rfc3339`), so the text comparison in SQL orders correctly.
    pub fn cutoff(&self, now: DateTime<Utc>) -> String {
        (now - self.max_age).to_rfc3339()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Pruned {
    pub events: usize,
    pub processes: usize,
    pub vacuumed_pages: i64,
}

const PRUNE_EVENTS: &str = "
DELETE FROM events WHERE id IN (
    SELECT id FROM events
    WHERE host = ?1 AND time < ?2
      AND id NOT IN (SELECT j.value FROM alerts a, json_each(a.events) j)
    LIMIT ?3)";

/// A replaced image (exec'd into something else) never gets an exit event, so it goes once
/// the image that replaced it has been pruned. A fork child that exec'd is not a live child.
const PRUNE_PROCESSES: &str = "
DELETE FROM processes WHERE rowid IN (
    SELECT p.rowid FROM processes p
    WHERE p.host = ?1
      AND ((p.exited IS NOT NULL AND p.exited < ?2)
           OR (p.replaced_by IS NOT NULL AND COALESCE(p.started, '') < ?2
               AND NOT EXISTS (SELECT 1 FROM processes r WHERE r.host = p.host AND r.key = p.replaced_by)))
      AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.host = p.host AND a.process = p.key)
      AND NOT EXISTS (SELECT 1 FROM processes c WHERE c.host = p.host AND c.parent = p.key
                      AND c.exited IS NULL AND c.replaced_by IS NULL)
    LIMIT ?3)";

pub fn prune_events_batch(conn: &Connection, host: &str, cutoff: &str, limit: usize) -> Result<usize> {
    Ok(conn.prepare_cached(PRUNE_EVENTS)?.execute(params![host, cutoff, limit as i64])?)
}

pub fn prune_processes_batch(conn: &Connection, host: &str, cutoff: &str, limit: usize) -> Result<usize> {
    Ok(conn.prepare_cached(PRUNE_PROCESSES)?.execute(params![host, cutoff, limit as i64])?)
}

/// One full retention pass over every host. Meant for a dedicated connection on a blocking
/// thread; it never wraps batches in a shared transaction.
pub fn run_pass(conn: &Connection, policy: &Policy, now: DateTime<Utc>) -> Result<Pruned> {
    let cutoff = policy.cutoff(now);
    let hosts: Vec<String> = conn.prepare("SELECT name FROM hosts")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    let mut out = Pruned::default();
    for host in &hosts {
        loop {
            let n = prune_events_batch(conn, host, &cutoff, policy.batch_rows)?;
            out.events += n;
            if n < policy.batch_rows {
                break;
            }
            std::thread::sleep(policy.pause);
        }
        loop {
            let n = prune_processes_batch(conn, host, &cutoff, policy.batch_rows)?;
            out.processes += n;
            if n == 0 {
                break;
            }
            std::thread::sleep(policy.pause);
        }
    }
    out.vacuumed_pages = incremental_vacuum(conn, policy.vacuum_pages)?;
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoVacuum {
    None,
    Full,
    Incremental,
}

pub fn auto_vacuum(conn: &Connection) -> Result<AutoVacuum> {
    Ok(match conn.query_row("PRAGMA auto_vacuum", [], |r| r.get::<_, i64>(0))? {
        1 => AutoVacuum::Full,
        2 => AutoVacuum::Incremental,
        _ => AutoVacuum::None,
    })
}

/// Returns the pages released. A no-op unless the file was created (or rebuilt by VACUUM)
/// with auto_vacuum = INCREMENTAL; otherwise free pages are only reused, never returned.
pub fn incremental_vacuum(conn: &Connection, pages: u32) -> Result<i64> {
    if auto_vacuum(conn)? != AutoVacuum::Incremental {
        return Ok(0);
    }
    let before = freelist(conn)?;
    let mut st = conn.prepare(&format!("PRAGMA incremental_vacuum({pages})"))?;
    let mut rows = st.query([])?;
    while rows.next()?.is_some() {}
    Ok(before - freelist(conn)?)
}

/// Switches an existing database to INCREMENTAL by rebuilding it. VACUUM copies the whole
/// file, holds the write lock until done and needs about twice the database size free on disk,
/// so run it offline or at startup, never from the background task.
pub fn convert_to_incremental(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")?;
    Ok(())
}

fn freelist(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?)
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub rows: Vec<(String, i64)>,
    pub db_bytes: i64,
    pub free_bytes: i64,
    pub wal_bytes: u64,
    pub auto_vacuum: AutoVacuum,
    pub oldest_event: Option<String>,
}

/// COUNT(*) walks the smallest index of each table, so this is a scan; call it on demand,
/// not per request on a hot path.
pub fn stats(conn: &Connection) -> Result<Stats> {
    let mut rows = Vec::new();
    for t in TABLES {
        rows.push((t.to_string(), conn.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))?));
    }
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let wal_bytes =
        conn.path().filter(|p| !p.is_empty()).and_then(|p| std::fs::metadata(format!("{p}-wal")).ok()).map(|m| m.len()).unwrap_or(0);
    // Per host so each MIN is one seek on events_host_time; a bare MIN(time) scans the table.
    let oldest_event = conn.query_row(
        "SELECT MIN(t) FROM (SELECT (SELECT MIN(time) FROM events e WHERE e.host = h.name) AS t FROM hosts h)",
        [],
        |r| r.get(0),
    )?;
    Ok(Stats {
        rows,
        db_bytes: page_size * pages,
        free_bytes: page_size * freelist(conn)?,
        wal_bytes,
        auto_vacuum: auto_vacuum(conn)?,
        oldest_event,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const SCHEMA: &str = r#"
CREATE TABLE hosts (name TEXT PRIMARY KEY, os TEXT NOT NULL, agent_version TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, events INTEGER NOT NULL DEFAULT 0,
    isolated INTEGER NOT NULL DEFAULT 0);
CREATE TABLE events (id INTEGER PRIMARY KEY, host TEXT NOT NULL, session TEXT NOT NULL,
    seq INTEGER NOT NULL, time TEXT NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL,
    target TEXT, body TEXT NOT NULL, UNIQUE (host, session, seq));
CREATE INDEX events_host_time ON events (host, time);
CREATE INDEX events_actor ON events (host, actor);
CREATE TABLE processes (host TEXT NOT NULL, key TEXT NOT NULL, pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL, parent TEXT, path TEXT NOT NULL, args TEXT, cwd TEXT,
    uid INTEGER NOT NULL, euid INTEGER NOT NULL, signing_id TEXT, team_id TEXT,
    platform INTEGER NOT NULL, started TEXT, exited TEXT, status INTEGER, exec_from TEXT,
    replaced_by TEXT, PRIMARY KEY (host, key));
CREATE INDEX processes_parent ON processes (host, parent);
CREATE TABLE alerts (id INTEGER PRIMARY KEY, host TEXT NOT NULL, rule TEXT NOT NULL,
    title TEXT NOT NULL, severity TEXT NOT NULL, tactic TEXT, technique TEXT, time TEXT NOT NULL,
    process TEXT NOT NULL, events TEXT NOT NULL, summary TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open');
CREATE INDEX alerts_host ON alerts (host, time);
CREATE TABLE actions (id INTEGER PRIMARY KEY, host TEXT NOT NULL, body TEXT NOT NULL,
    requested TEXT NOT NULL, delivered TEXT, result TEXT, ok INTEGER);
"#;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0).unwrap()
    }

    fn days_ago(d: i64) -> String {
        (now() - chrono::Duration::days(d)).to_rfc3339()
    }

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c.execute("INSERT INTO hosts VALUES ('h', 'macos', 't', ?1, ?1, 0, 0)", [days_ago(0)]).unwrap();
        c
    }

    fn event(c: &Connection, seq: i64, time: &str) -> i64 {
        c.execute(
            "INSERT INTO events (host, session, seq, time, kind, actor, body) VALUES ('h', 's', ?1, ?2, 'exec', '1.1', ?3)",
            params![seq, time, "x".repeat(200)],
        )
        .unwrap();
        c.last_insert_rowid()
    }

    fn process(c: &Connection, key: &str, parent: Option<&str>, started: &str, exited: Option<&str>, replaced_by: Option<&str>) {
        c.execute(
            "INSERT INTO processes (host, key, pid, ppid, parent, path, uid, euid, platform, started, exited, replaced_by)
             VALUES ('h', ?1, 1, 1, ?2, '/bin/x', 501, 501, 1, ?3, ?4, ?5)",
            params![key, parent, started, exited, replaced_by],
        )
        .unwrap();
    }

    fn alert(c: &Connection, process: &str, events: &[i64]) {
        c.execute(
            "INSERT INTO alerts (host, rule, title, severity, time, process, events, summary)
             VALUES ('h', 'r', 't', 'high', ?1, ?2, ?3, 's')",
            params![days_ago(40), process, serde_json::to_string(events).unwrap()],
        )
        .unwrap();
    }

    fn keys(c: &Connection) -> Vec<String> {
        c.prepare("SELECT key FROM processes ORDER BY key").unwrap().query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    }

    fn count(c: &Connection, t: &str) -> i64 {
        c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn old_events_go_new_and_alerted_ones_stay() {
        let c = db();
        let old: Vec<i64> = (0..10).map(|i| event(&c, i, &days_ago(40))).collect();
        let fresh = event(&c, 100, &days_ago(1));
        alert(&c, "9.9", &[old[3], old[7]]);

        let p = run_pass(&c, &Policy::days(30), now()).unwrap();
        assert_eq!(p.events, 8);
        let left: Vec<i64> =
            c.prepare("SELECT id FROM events ORDER BY id").unwrap().query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
        assert_eq!(left, vec![old[3], old[7], fresh]);
        assert_eq!(count(&c, "alerts"), 1, "alerts are never pruned");
    }

    #[test]
    fn cutoff_compares_correctly_with_fractional_seconds() {
        let c = db();
        let cut = now() - chrono::Duration::days(30);
        event(&c, 0, &(cut - chrono::Duration::milliseconds(5)).to_rfc3339());
        event(&c, 1, &(cut + chrono::Duration::milliseconds(5)).to_rfc3339());
        event(&c, 2, &cut.to_rfc3339());
        assert_eq!(run_pass(&c, &Policy::days(30), now()).unwrap().events, 1);
    }

    #[test]
    fn batches_are_bounded() {
        let c = db();
        for i in 0..25 {
            event(&c, i, &days_ago(40));
        }
        assert_eq!(prune_events_batch(&c, "h", &days_ago(30), 10).unwrap(), 10);
        assert_eq!(count(&c, "events"), 15);
        let p = run_pass(&c, &Policy { batch_rows: 4, pause: Duration::ZERO, ..Policy::days(30) }, now()).unwrap();
        assert_eq!((p.events, count(&c, "events")), (15, 0));
    }

    #[test]
    fn process_rules() {
        let c = db();
        let (old, new) = (days_ago(40), days_ago(1));
        process(&c, "1.1", None, &old, None, None);
        process(&c, "10.1", Some("1.1"), &old, Some(&old), None);
        process(&c, "11.1", Some("1.1"), &old, Some(&old), None);
        process(&c, "12.1", Some("1.1"), &old, None, None);
        process(&c, "20.1", Some("1.1"), &old, Some(&old), None);
        process(&c, "21.1", Some("20.1"), &old, None, None);
        process(&c, "30.1", Some("1.1"), &old, None, Some("30.2"));
        process(&c, "30.2", Some("1.1"), &old, Some(&old), None);
        process(&c, "40.1", Some("1.1"), &old, Some(&new), None);
        alert(&c, "11.1", &[]);

        let p = run_pass(&c, &Policy::days(30), now()).unwrap();
        assert_eq!(keys(&c), vec!["1.1", "11.1", "12.1", "20.1", "21.1", "40.1"]);
        assert_eq!(p.processes, 3, "10.1, then 30.2, then 30.1 once its replacement is gone");
    }

    #[test]
    fn exec_predecessor_of_an_alerted_image_is_kept() {
        let c = db();
        let old = days_ago(40);
        process(&c, "30.1", None, &old, None, Some("30.2"));
        process(&c, "30.2", None, &old, Some(&old), None);
        alert(&c, "30.2", &[]);
        run_pass(&c, &Policy::days(30), now()).unwrap();
        assert_eq!(keys(&c), vec!["30.1", "30.2"]);
    }

    #[test]
    fn stats_report_rows_and_oldest_event() {
        let c = db();
        event(&c, 0, &days_ago(5));
        event(&c, 1, &days_ago(2));
        let s = stats(&c).unwrap();
        assert_eq!(s.rows.iter().find(|(t, _)| t == "events").unwrap().1, 2);
        assert_eq!(s.rows.iter().find(|(t, _)| t == "hosts").unwrap().1, 1);
        assert_eq!(s.oldest_event.as_deref(), Some(days_ago(5).as_str()));
        assert!(s.db_bytes > 0);
        assert_eq!(s.wal_bytes, 0);
    }

    struct TempDb(std::path::PathBuf);

    impl TempDb {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("nightjar-retention-{}-{name}.db", std::process::id()));
            Self(p)
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            for ext in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{ext}", self.0.display()));
            }
        }
    }

    fn fill(c: &Connection, n: i64) {
        c.execute("INSERT INTO hosts VALUES ('h', 'macos', 't', ?1, ?1, 0, 0)", [days_ago(0)]).unwrap();
        let tx = c.unchecked_transaction().unwrap();
        for i in 0..n {
            event(&tx, i, &days_ago(40));
        }
        tx.commit().unwrap();
    }

    #[test]
    fn incremental_vacuum_returns_pages_on_a_fresh_db() {
        let t = TempDb::new("fresh");
        let c = Connection::open(&t.0).unwrap();
        c.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL;").unwrap();
        c.execute_batch(SCHEMA).unwrap();
        fill(&c, 3000);
        assert_eq!(auto_vacuum(&c).unwrap(), AutoVacuum::Incremental);
        let before = stats(&c).unwrap();
        assert!(before.wal_bytes > 0);

        let p = run_pass(&c, &Policy { vacuum_pages: 100_000, ..Policy::days(30) }, now()).unwrap();
        assert_eq!(p.events, 3000);
        assert!(p.vacuumed_pages > 0);
        let after = stats(&c).unwrap();
        assert_eq!(after.free_bytes, 0);
        assert!(after.db_bytes < before.db_bytes / 4, "{} vs {}", after.db_bytes, before.db_bytes);
    }

    #[test]
    fn existing_db_needs_vacuum_to_switch_mode() {
        let t = TempDb::new("existing");
        let c = Connection::open(&t.0).unwrap();
        c.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
        c.execute_batch(SCHEMA).unwrap();
        fill(&c, 3000);
        c.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;").unwrap();
        assert_eq!(auto_vacuum(&c).unwrap(), AutoVacuum::None, "the pragma alone is ignored once tables exist");

        let p = run_pass(&c, &Policy::days(30), now()).unwrap();
        assert_eq!(p.vacuumed_pages, 0);
        assert!(stats(&c).unwrap().free_bytes > 0, "deleted pages stay in the file for reuse");

        convert_to_incremental(&c).unwrap();
        assert_eq!(auto_vacuum(&c).unwrap(), AutoVacuum::Incremental);
        assert_eq!(stats(&c).unwrap().free_bytes, 0, "VACUUM also drops the free pages");
    }
}
