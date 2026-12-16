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
    // v2 — user annotations, per-device history, alerts.
    // Annotations are keyed by device id without a foreign key: a forgotten device that comes
    // back (same MAC) finds its notes again. Devices known before the upgrade are approved, so
    // only devices discovered afterwards show as "new, not validated".
    r#"
CREATE TABLE annotations (
  device_id TEXT PRIMARY KEY,
  notes     TEXT NOT NULL DEFAULT '',
  tags      TEXT NOT NULL DEFAULT '[]',
  owner     TEXT NOT NULL DEFAULT '',
  critical  INTEGER NOT NULL DEFAULT 0,
  approved  INTEGER NOT NULL DEFAULT 0,
  updated   INTEGER NOT NULL
);
INSERT INTO annotations (device_id, approved, updated) SELECT id, 1, last_seen FROM devices;
CREATE TABLE device_events (
  id        INTEGER PRIMARY KEY,
  device_id TEXT NOT NULL,
  ts        INTEGER NOT NULL,
  kind      TEXT NOT NULL,
  message   TEXT NOT NULL,
  data      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_device_events ON device_events(device_id, ts);
CREATE INDEX idx_device_events_ts ON device_events(ts);
CREATE TABLE alerts (
  id        INTEGER PRIMARY KEY,
  key       TEXT NOT NULL,
  kind      TEXT NOT NULL,
  severity  TEXT NOT NULL,
  device_id TEXT,
  title     TEXT NOT NULL,
  detail    TEXT NOT NULL DEFAULT '',
  first_ts  INTEGER NOT NULL,
  last_ts   INTEGER NOT NULL,
  status    TEXT NOT NULL DEFAULT 'open',
  acked_ts  INTEGER,
  resolved_ts INTEGER
);
CREATE UNIQUE INDEX idx_alerts_live ON alerts(key) WHERE status != 'resolved';
CREATE INDEX idx_alerts_ts ON alerts(last_ts);
"#,
    // v3 — observation engine (see docs/platform/NETWORK_INTELLIGENCE_PLAN.md).
    // `mac_identities`: every MAC seen and the device it belongs to; `randomized` is the U/L bit
    // (second hex digit in 2,3,6,7,a,b,e,f). `arp_observations`: IP↔MAC bindings from any
    // collector, kept 7 days, input of the IP-conflict and gateway-spoofing rules.
    // `network_policies`: what the user expects of a network (critical, allowed DHCP servers).
    r#"
CREATE TABLE mac_identities (
  mac        TEXT PRIMARY KEY,
  device_id  TEXT NOT NULL,
  randomized INTEGER NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL
);
CREATE INDEX idx_mac_identities_device ON mac_identities(device_id);
INSERT OR IGNORE INTO mac_identities (mac, device_id, randomized, first_seen, last_seen)
  SELECT mac, device_id, substr(mac, 2, 1) IN ('2','3','6','7','a','b','e','f'),
         MIN(last_seen), MAX(last_seen)
  FROM interfaces WHERE mac IS NOT NULL GROUP BY mac;
CREATE TABLE arp_observations (
  ip         TEXT NOT NULL,
  mac        TEXT NOT NULL,
  source     TEXT NOT NULL,
  collector  TEXT NOT NULL DEFAULT 'local',
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  hits       INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (ip, mac)
);
CREATE INDEX idx_arp_observations_mac ON arp_observations(mac);
CREATE INDEX idx_arp_observations_seen ON arp_observations(last_seen);
CREATE TABLE network_policies (
  network_id   TEXT PRIMARY KEY,
  critical     INTEGER NOT NULL DEFAULT 0,
  dhcp_servers TEXT NOT NULL DEFAULT '[]',
  updated      INTEGER NOT NULL
);
"#,
    // v4 — application probes: certificates served by devices and their web landing pages.
    // Only what devices serve is stored, never what they visit.
    r#"
CREATE TABLE tls_certs (
  device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  port        INTEGER NOT NULL,
  subject     TEXT,
  subject_org TEXT,
  issuer      TEXT,
  issuer_org  TEXT,
  san         TEXT NOT NULL DEFAULT '[]',
  not_before  INTEGER NOT NULL,
  not_after   INTEGER NOT NULL,
  self_signed INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  first_seen  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL,
  PRIMARY KEY (device_id, port)
);
CREATE INDEX idx_tls_certs_expiry ON tls_certs(not_after);
CREATE TABLE web_services (
  device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  port         INTEGER NOT NULL,
  tls          INTEGER NOT NULL,
  status       INTEGER,
  title        TEXT,
  server       TEXT,
  favicon_mmh3 INTEGER,
  first_seen   INTEGER NOT NULL,
  last_seen    INTEGER NOT NULL,
  PRIMARY KEY (device_id, port)
);
"#,
    // v5: services the devices announce themselves (mDNS / DNS-SD, SSDP / UPnP).
    r#"
CREATE TABLE announcements (
  device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  proto      TEXT NOT NULL,
  service    TEXT NOT NULL,
  instance   TEXT NOT NULL DEFAULT '',
  data       TEXT NOT NULL DEFAULT '{}',
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  PRIMARY KEY (device_id, proto, service, instance)
);
"#,
    // v6: image update checks (opt-in), one row per Docker host and image reference.
    r#"
CREATE TABLE image_checks (
  host_key      TEXT NOT NULL,
  image         TEXT NOT NULL,
  status        TEXT NOT NULL,
  local_digest  TEXT,
  remote_digest TEXT,
  error         TEXT,
  checked       INTEGER NOT NULL,
  PRIMARY KEY (host_key, image)
);
"#,
    // v7: round-trip time of hosts at each discovery scan (Monitoring), kept 7 days.
    r#"
CREATE TABLE latency_samples (
  device_id TEXT NOT NULL,
  ts        INTEGER NOT NULL,
  rtt_us    INTEGER NOT NULL
);
CREATE INDEX idx_latency_ts ON latency_samples(ts);
CREATE INDEX idx_latency_device ON latency_samples(device_id, ts);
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
