//! Schema and versioned migrations (`PRAGMA user_version`).

use anyhow::Context;
use rusqlite::Connection;

/// Each entry migrates from version `i` to `i + 1`. Never edit a released entry: append.
const MIGRATIONS: &[&str] = &[
    // v1 — initial schema (SPEC §4)
    r#"
CREATE TABLE devices (
  id            TEXT PRIMARY KEY,
  kind          TEXT NOT NULL,
  role          TEXT,
  category      TEXT,
  name          TEXT,
  hostname      TEXT,
  vendor        TEXT,
  os            TEXT,
  os_family     TEXT,
  os_accuracy   INTEGER,
  image         TEXT,
  status        TEXT NOT NULL,
  ports         TEXT NOT NULL DEFAULT '[]',
  meta          TEXT NOT NULL DEFAULT '{}',
  first_seen    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL,
  deep_scanned  INTEGER
);
CREATE TABLE networks (
  id        TEXT PRIMARY KEY,
  kind      TEXT NOT NULL,
  name      TEXT,
  cidr      TEXT,
  driver    TEXT,
  gateway   TEXT,
  meta      TEXT NOT NULL DEFAULT '{}',
  last_seen INTEGER NOT NULL
);
CREATE TABLE interfaces (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  ip TEXT, ipv6 TEXT, mac TEXT, vendor TEXT,
  iface      TEXT,
  gateway    TEXT,
  status     TEXT NOT NULL,
  last_seen  INTEGER NOT NULL,
  UNIQUE(device_id, network_id, ip)
);
CREATE INDEX idx_interfaces_device ON interfaces(device_id);
CREATE INDEX idx_interfaces_network ON interfaces(network_id);
CREATE INDEX idx_interfaces_ip ON interfaces(ip);
CREATE INDEX idx_interfaces_mac ON interfaces(mac);
CREATE TABLE scans (
  id INTEGER PRIMARY KEY,
  type TEXT, trigger TEXT, status TEXT,
  started INTEGER, finished INTEGER,
  summary TEXT, error TEXT
);
CREATE TABLE logs (id INTEGER PRIMARY KEY, ts INTEGER, level TEXT, source TEXT, message TEXT);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"#,
];

pub const LATEST_VERSION: i64 = MIGRATIONS.len() as i64;

pub fn configure(conn: &Connection, file_backed: bool) -> anyhow::Result<()> {
    if file_backed {
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            tracing::warn!("SQLite WAL mode unavailable, using {mode}");
        }
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(())
}

pub fn migrate(conn: &mut Connection) -> anyhow::Result<()> {
    let current: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current > LATEST_VERSION {
        anyhow::bail!("database schema v{current} is newer than this binary (v{LATEST_VERSION})");
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(current as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)
            .with_context(|| format!("migration to v{} failed", i + 1))?;
        tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        tx.commit()?;
        tracing::info!("database migrated to schema v{}", i + 1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_and_is_idempotent() {
        let mut c = Connection::open_in_memory().unwrap();
        configure(&c, false).unwrap();
        migrate(&mut c).unwrap();
        migrate(&mut c).unwrap();
        let v: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_VERSION);
        let fk: i64 = c
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fk, 1);
    }

    #[test]
    fn refuses_newer_schema() {
        let mut c = Connection::open_in_memory().unwrap();
        c.pragma_update(None, "user_version", 999).unwrap();
        assert!(migrate(&mut c).is_err());
    }
}
