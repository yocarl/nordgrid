//! Read-only telemetry and consistent snapshots, on separate SQLite connections
//! so they never hold the gateway's own database lock.

use crate::fleet::MonthUsage;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Datelike, Duration, Months, Utc};
use rusqlite::{Connection, OpenFlags, params};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub struct MessageStats {
    pub failed_24h: i64,
    pub last_message_at: Option<DateTime<Utc>>,
    pub usage: BTreeMap<String, MonthUsage>,
}

fn open_ro(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_context(|| format!("open {}", path.display()))?;
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(c)
}

pub fn message_stats(db_path: &Path) -> Result<MessageStats> {
    let conn = open_ro(db_path)?;
    let now = Utc::now();
    // First day of the month two months back, so late receipts still update closed months.
    let mut start = now.date_naive().with_day(1).context("month start")?;
    for _ in 0..2 {
        start = (start - Duration::days(1)).with_day(1).context("month start")?;
    }
    let last: Option<String> = conn.query_row("SELECT MAX(created_at) FROM messages", [], |r| r.get(0))?;
    // One month at a time, so `idx_msg_by_status` answers it alone. It is sorted by UPPER(status), and the plain
    // status counts only what it always counted.
    let mut stmt = conn.prepare(
        "SELECT COUNT(*), COALESCE(SUM(direction = 'INBOUND'), 0), COALESCE(SUM(payload_size), 0) FROM messages
         WHERE UPPER(status) IN ('RECEIVED', 'DELIVERED', 'SENT') AND status IN ('RECEIVED', 'DELIVERED', 'SENT')
           AND created_at >= ?1 AND created_at < ?2",
    )?;
    let mut usage = BTreeMap::new();
    while last.as_deref().is_some_and(|l| l >= start.to_string().as_str()) {
        let next = start.checked_add_months(Months::new(1)).context("next month")?;
        let (count, inbound, bytes) = stmt
            .query_row(params![start.to_string(), next.to_string()], |r| Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get(2)?)))?;
        if count > 0 {
            usage.insert(start.format("%Y-%m").to_string(), MonthUsage { inbound, outbound: count - inbound, bytes });
        }
        start = next;
    }
    let failed_24h = conn.query_row(
        "SELECT COUNT(*) FROM messages WHERE status = 'FAILED' AND created_at >= ?1",
        params![(now - Duration::hours(24)).to_rfc3339()],
        |r| r.get(0),
    )?;
    Ok(MessageStats {
        failed_24h,
        last_message_at: last
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.with_timezone(&Utc)),
        usage,
    })
}

/// Copies the data directory to `out` with every SQLite database captured transactionally.
/// The evidence vault and logs are left out: vault files are immutable and backed up separately.
pub fn snapshot(data_dir: &Path, out: &Path) -> Result<()> {
    if out.exists() {
        bail!("snapshot target {} already exists", out.display());
    }
    fs::create_dir_all(out)?;
    copy_tree(data_dir, out, true)
}

fn copy_tree(from: &Path, to: &Path, top: bool) -> Result<()> {
    for entry in fs::read_dir(from).with_context(|| format!("read {}", from.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        let n = name.to_string_lossy();
        // file_type() does not follow symlinks, so links are never copied out of the data directory.
        let ft = entry.file_type()?;
        let dest = to.join(&name);
        if ft.is_dir() {
            if n == "logs" || (top && n == "vault") {
                continue;
            }
            fs::create_dir_all(&dest)?;
            copy_tree(&entry.path(), &dest, false)?;
        } else if ft.is_file() {
            if n.ends_with("-wal") || n.ends_with("-shm") || n.ends_with(".tmp") {
                continue;
            }
            if n.ends_with(".sqlite") {
                let target = dest.to_str().context("snapshot path is not valid UTF-8")?;
                open_ro(&entry.path())?
                    .execute("VACUUM INTO ?1", params![target])
                    .with_context(|| format!("snapshot {}", entry.path().display()))?;
            } else if let Err(e) = copy_with_time(&entry.path(), &dest) {
                // A partner may collect an SFTP file while we copy; that file is simply gone.
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e).with_context(|| format!("copy {}", entry.path().display()));
                }
            }
        }
    }
    Ok(())
}

/// The gateway goes by the age of files, and a move to another server must not make them new again.
fn copy_with_time(from: &Path, to: &Path) -> std::io::Result<()> {
    let written = fs::metadata(from)?.modified()?;
    fs::copy(from, to)?;
    fs::File::options().write(true).open(to)?.set_modified(written)
}

pub fn integrity_check(db_path: &Path) -> Result<()> {
    let res: String = open_ro(db_path)?.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if res != "ok" {
        bail!("{} failed its integrity check: {res}", db_path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    #[test]
    fn snapshot_is_consistent_and_skips_vault_and_logs() {
        let root = std::env::temp_dir().join(format!("ng-snap-{}", uuid::Uuid::new_v4()));
        let data = root.join("data");
        fs::create_dir_all(data.join("vault/2026")).unwrap();
        fs::create_dir_all(data.join("logs")).unwrap();
        fs::create_dir_all(data.join("sftp/p1/outbound")).unwrap();
        fs::write(data.join("vault/2026/x"), b"v").unwrap();
        fs::write(data.join("sftp/p1/outbound/a.edi"), b"UNB").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(20 * 86400);
        fs::File::options().write(true).open(data.join("sftp/p1/outbound/a.edi")).unwrap().set_modified(old).unwrap();
        // Keep the database open, with rows still in the WAL, while it is captured.
        let db = Database::open(&data.join("nordgrid.sqlite")).unwrap();
        db.set_setting("k", "v").unwrap();
        let out = root.join("out");
        snapshot(&data, &out).unwrap();
        integrity_check(&out.join("nordgrid.sqlite")).unwrap();
        assert!(fs::metadata(out.join("sftp/p1/outbound/a.edi")).unwrap().modified().unwrap() < old + std::time::Duration::from_secs(2), "files keep their age");
        let copy = Database::open(&out.join("nordgrid.sqlite")).unwrap();
        assert_eq!(copy.get_setting("k").unwrap().as_deref(), Some("v"));
        assert!(out.join("sftp/p1/outbound/a.edi").exists());
        assert!(!out.join("vault").exists() && !out.join("logs").exists());
        assert!(snapshot(&data, &out).is_err());
        assert_eq!(message_stats(&data.join("nordgrid.sqlite")).unwrap().failed_24h, 0);
        fs::remove_dir_all(root).unwrap();
    }

    /// Usage is what customers pay for, so after any mix of changes it must equal a count of the messages themselves.
    #[test]
    fn totals_equal_a_full_count_after_a_long_random_mix() {
        let root = std::env::temp_dir().join(format!("ng-usage-{}", uuid::Uuid::new_v4()));
        let path = root.join("nordgrid.sqlite");
        let db = Database::open(&path).unwrap();
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch("PRAGMA synchronous = OFF; PRAGMA busy_timeout = 5000;").unwrap();
        let now = Utc::now();
        let first = (0..2).fold(now.date_naive().with_day(1).unwrap(), |d, _| (d - Duration::days(1)).with_day(1).unwrap());
        let mut seed = 7u64;
        let mut rnd = |n: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        let statuses = ["RECEIVED", "SENT", "DELIVERED", "FAILED", "DUPLICATE", "PENDING", "delivered"];
        for step in 0..4000 {
            let (id, status) = (rnd(step / 2 + 1).to_string(), statuses[rnd(7) as usize]);
            match rnd(20) {
                0 => raw.execute("DELETE FROM messages WHERE id = ?1", [&id]).unwrap(),
                1..=8 => raw.execute("UPDATE messages SET status = ?2 WHERE id = ?1", [&id, status]).unwrap(),
                _ => raw.execute(
                    "INSERT INTO messages SELECT ?1, ?2, ?3, ?4, NULL, 'p', 'm', 's', 'r', 'f', 't', ?5, 'h', 'x', 'x', 'x', 'x',
                         NULL, NULL, NULL, NULL, 0, 0, 0, NULL, NULL, NULL, NULL, '{}', '{}', ?6, ?6",
                    params![format!("n{step}"), ["AS2", "SFTP", "OFTP2"][rnd(3) as usize], ["INBOUND", "OUTBOUND"][rnd(2) as usize],
                        status, rnd(1 << 40) as i64, (now - Duration::minutes(rnd(150 * 24 * 60) as i64)).to_rfc3339()],
                ).unwrap(),
            };
            if step % 7 == 0 {
                raw.execute("UPDATE messages SET id = ?1 WHERE id = ?2", [format!("{}", step / 7), format!("n{step}")]).unwrap();
            }
            if step % 500 != 499 {
                continue;
            }
            // Counts the table itself, never an index.
            let count = |what: &str, filter: &str| -> i64 {
                raw.query_row(&format!("SELECT COALESCE({what}, 0) FROM messages NOT INDEXED WHERE {filter}"), [], |r| r.get(0)).unwrap()
            };
            let usage = message_stats(&path).unwrap().usage;
            assert_eq!(usage.keys().min(), Some(&first.format("%Y-%m").to_string()));
            for (month, u) in &usage {
                let counted = format!("created_at LIKE '{month}-%' AND status IN ('RECEIVED', 'DELIVERED', 'SENT')");
                assert_eq!(u.inbound, count("COUNT(*)", &format!("{counted} AND direction = 'INBOUND'")), "{month}");
                assert_eq!(u.outbound, count("COUNT(*)", &format!("{counted} AND direction = 'OUTBOUND'")), "{month}");
                assert_eq!(u.bytes, count("SUM(payload_size)", &counted), "{month}");
            }
            let platform = crate::models::PlatformInfo { version: "".into(), os: "".into(), arch: "".into(), data_dir: "".into(), uptime_secs: 0 };
            let s = db.stats(vec![], platform).unwrap();
            assert_eq!(s.total_messages, count("COUNT(*)", "1"));
            assert_eq!(s.delivered_count, count("COUNT(*)", "status IN ('DELIVERED', 'RECEIVED')"));
            assert_eq!(s.failed_count, count("COUNT(*)", "status = 'FAILED'"));
            assert_eq!(s.duplicate_blocked_count, count("COUNT(*)", "status = 'DUPLICATE'"));
            for (protocol, n) in &s.by_protocol {
                assert_eq!(*n, count("COUNT(*)", &format!("protocol = '{protocol}'")), "{protocol}");
            }
            integrity_check(&path).unwrap();
        }
        let plan: String = raw.query_row(
            "EXPLAIN QUERY PLAN SELECT COUNT(*), SUM(direction = 'INBOUND'), SUM(payload_size) FROM messages
             WHERE UPPER(status) IN ('RECEIVED', 'SENT') AND status IN ('RECEIVED', 'SENT') AND created_at >= '2026-10' AND created_at < '2026-11'", [], |r| r.get(3)).unwrap();
        assert!(plan.contains("COVERING INDEX idx_msg_by_status"), "{plan}");
        fs::remove_dir_all(root).unwrap();
    }
}
