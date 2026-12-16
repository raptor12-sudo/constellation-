//! Read models and small write helpers (logs, scans, settings).

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::Value;

use super::alerts::{self, DeviceHealth, NetworkPolicy};
use crate::{config::Settings, events::LogLine};

pub const MAX_LOGS: i64 = 5_000;
pub const MAX_SCANS: i64 = 500;

// ---------------------------------------------------------------- journal

pub fn insert_log(
    c: &Connection,
    ts: i64,
    level: &str,
    source: &str,
    msg: &str,
) -> anyhow::Result<LogLine> {
    c.execute(
        "INSERT INTO logs (ts, level, source, message) VALUES (?1, ?2, ?3, ?4)",
        params![ts, level, source, msg],
    )?;
    let id = c.last_insert_rowid();
    if id % 100 == 0 {
        c.execute(
            "DELETE FROM logs WHERE id <= (SELECT id FROM logs ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            [MAX_LOGS],
        )?;
    }
    Ok(LogLine {
        id,
        ts,
        level: level.into(),
        source: source.into(),
        message: msg.into(),
    })
}

fn level_rank(l: &str) -> i64 {
    match l {
        "error" => 2,
        "warn" => 1,
        _ => 0,
    }
}

/// Lines with `id > after_id` (oldest first), or the latest `limit` lines when `after_id` is None.
/// `min_level` keeps lines at that level or above.
pub fn list_logs(
    c: &Connection,
    after_id: Option<i64>,
    limit: i64,
    min_level: Option<&str>,
) -> anyhow::Result<Vec<LogLine>> {
    let limit = limit.clamp(1, 1000);
    let min = min_level.map(level_rank).unwrap_or(0);
    let lvl = "CASE level WHEN 'error' THEN 2 WHEN 'warn' THEN 1 ELSE 0 END";
    let map = |r: &Row| -> rusqlite::Result<LogLine> {
        Ok(LogLine {
            id: r.get(0)?,
            ts: r.get(1)?,
            level: r.get(2)?,
            source: r.get(3)?,
            message: r.get(4)?,
        })
    };
    let mut out: Vec<LogLine> = match after_id {
        Some(after) => {
            let sql = format!(
                "SELECT id, ts, level, source, message FROM logs WHERE id > ?1 AND {lvl} >= ?2 ORDER BY id ASC LIMIT ?3"
            );
            let mut st = c.prepare(&sql)?;
            st.query_map(params![after, min, limit], map)?
                .collect::<Result<_, _>>()?
        }
        None => {
            let sql = format!(
                "SELECT id, ts, level, source, message FROM logs WHERE {lvl} >= ?1 ORDER BY id DESC LIMIT ?2"
            );
            let mut st = c.prepare(&sql)?;
            let mut v: Vec<LogLine> = st
                .query_map(params![min, limit], map)?
                .collect::<Result<_, _>>()?;
            v.reverse();
            v
        }
    };
    out.shrink_to_fit();
    Ok(out)
}

// ---------------------------------------------------------------- scans

#[derive(Debug, Clone, Serialize)]
pub struct ScanRow {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub trigger: String,
    pub status: String,
    pub started: i64,
    pub finished: Option<i64>,
    pub summary: Option<String>,
    pub error: Option<String>,
}

fn scan_row(r: &Row) -> rusqlite::Result<ScanRow> {
    Ok(ScanRow {
        id: r.get(0)?,
        kind: r.get(1)?,
        trigger: r.get(2)?,
        status: r.get(3)?,
        started: r.get(4)?,
        finished: r.get(5)?,
        summary: r.get(6)?,
        error: r.get(7)?,
    })
}

const SCAN_COLS: &str = "id, type, trigger, status, started, finished, summary, error";

pub fn insert_scan(c: &Connection, kind: &str, trigger: &str, now: i64) -> anyhow::Result<i64> {
    c.execute(
        "INSERT INTO scans (type, trigger, status, started) VALUES (?1, ?2, 'running', ?3)",
        params![kind, trigger, now],
    )?;
    let id = c.last_insert_rowid();
    c.execute(
        "DELETE FROM scans WHERE id <= (SELECT id FROM scans ORDER BY id DESC LIMIT 1 OFFSET ?1)",
        [MAX_SCANS],
    )?;
    Ok(id)
}

pub fn finish_scan(
    c: &Connection,
    id: i64,
    status: &str,
    summary: Option<&str>,
    error: Option<&str>,
    now: i64,
) -> anyhow::Result<()> {
    c.execute(
        "UPDATE scans SET status = ?2, finished = ?3, summary = ?4, error = ?5 WHERE id = ?1",
        params![id, status, now, summary, error],
    )?;
    Ok(())
}

/// Scans left `running` by a crash or restart.
pub fn interrupt_stale_scans(c: &Connection, now: i64) -> anyhow::Result<usize> {
    Ok(c.execute(
        "UPDATE scans SET status = 'interrupted', finished = ?1 WHERE status = 'running'",
        [now],
    )?)
}

pub fn list_scans(c: &Connection, limit: i64) -> anyhow::Result<Vec<ScanRow>> {
    let mut st = c.prepare(&format!(
        "SELECT {SCAN_COLS} FROM scans ORDER BY id DESC LIMIT ?1"
    ))?;
    let rows = st
        .query_map([limit.clamp(1, MAX_SCANS)], scan_row)?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

pub fn running_scans(c: &Connection) -> anyhow::Result<Vec<ScanRow>> {
    let mut st = c.prepare(&format!(
        "SELECT {SCAN_COLS} FROM scans WHERE status = 'running' ORDER BY id"
    ))?;
    let rows = st.query_map([], scan_row)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

pub fn last_finished_scan(c: &Connection, kind: &str) -> anyhow::Result<Option<ScanRow>> {
    Ok(c
        .query_row(
            &format!("SELECT {SCAN_COLS} FROM scans WHERE type = ?1 AND status != 'running' ORDER BY id DESC LIMIT 1"),
            [kind],
            scan_row,
        )
        .optional()?)
}

// ---------------------------------------------------------------- settings

const SETTINGS_KEY: &str = "scan_settings";

pub fn load_settings(c: &Connection) -> anyhow::Result<Option<Settings>> {
    let raw: Option<String> = c
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [SETTINGS_KEY],
            |r| r.get(0),
        )
        .optional()?;
    Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
}

pub fn save_settings(c: &Connection, s: &Settings) -> anyhow::Result<()> {
    c.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![SETTINGS_KEY, serde_json::to_string(s)?],
    )?;
    Ok(())
}

/// Small JSON values kept across restarts (`settings` table, own keys).
pub fn get_kv<T: serde::de::DeserializeOwned>(
    c: &Connection,
    key: &str,
) -> anyhow::Result<Option<T>> {
    let raw: Option<String> = c
        .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
}

pub fn set_kv<T: Serialize>(c: &Connection, key: &str, v: &T) -> anyhow::Result<()> {
    c.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, serde_json::to_string(v)?],
    )?;
    Ok(())
}

pub fn del_kv(c: &Connection, key: &str) -> anyhow::Result<()> {
    c.execute("DELETE FROM settings WHERE key = ?1", [key])?;
    Ok(())
}

pub fn clear_settings(c: &Connection) -> anyhow::Result<()> {
    c.execute("DELETE FROM settings WHERE key = ?1", [SETTINGS_KEY])?;
    Ok(())
}

// ---------------------------------------------------------------- inventory

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceDto {
    pub id: i64,
    pub network_id: String,
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub iface: Option<String>,
    pub gateway: Option<String>,
    pub status: String,
    pub last_seen: i64,
    /// Locally administered MAC (U/L bit): a "private" address that may rotate.
    pub randomized: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceDto {
    pub id: String,
    pub kind: String,
    pub role: Option<String>,
    pub category: Option<String>,
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub os: Option<String>,
    pub os_family: Option<String>,
    pub os_accuracy: Option<i64>,
    pub image: Option<String>,
    pub status: String,
    pub ports: Value,
    pub meta: Value,
    pub first_seen: i64,
    pub last_seen: i64,
    pub deep_scanned: Option<i64>,
    pub interfaces: Vec<InterfaceDto>,
    pub notes: Annotations,
    /// Live alerts on this device (worst severity, security, unread).
    pub health: DeviceHealth,
    /// Web services found by the application probes (title, certificate…), by port.
    pub services: Vec<WebServiceDto>,
    /// What the device announces on the LAN (mDNS / SSDP).
    pub announcements: Vec<AnnouncementDto>,
    /// Image update check (containers, when enabled).
    pub update: Option<super::images::ImageCheckDto>,
}

/// Key of a container's image check: (Docker host key, image).
fn image_key(d: &DeviceDto) -> Option<(String, String)> {
    let image = d.image.clone().filter(|_| d.kind == "container")?;
    let host = d
        .meta
        .pointer("/docker_host/key")
        .and_then(|v| v.as_str())
        .unwrap_or("local")
        .to_string();
    Some((host, image))
}

/// A service announced by a device (mDNS / DNS-SD or SSDP / UPnP).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AnnouncementDto {
    pub proto: String,
    pub service: String,
    pub instance: String,
    pub fields: Value,
    pub last_seen: i64,
}

/// Announcements by device (one device if `id` is given).
fn load_announcements(
    c: &Connection,
    id: Option<&str>,
) -> anyhow::Result<HashMap<String, Vec<AnnouncementDto>>> {
    let mut out: HashMap<String, Vec<AnnouncementDto>> = HashMap::new();
    let mut st = c.prepare(
        "SELECT device_id, proto, service, instance, data, last_seen FROM announcements
         WHERE ?1 IS NULL OR device_id = ?1 ORDER BY proto, service, instance",
    )?;
    for row in st.query_map([id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            AnnouncementDto {
                proto: r.get(1)?,
                service: r.get(2)?,
                instance: r.get(3)?,
                fields: json_col(r.get(4)?, Value::Object(Default::default())),
                last_seen: r.get(5)?,
            },
        ))
    })? {
        let (dev, a) = row?;
        out.entry(dev).or_default().push(a);
    }
    Ok(out)
}

/// Certificate served by a device.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CertDto {
    pub subject: Option<String>,
    pub subject_org: Option<String>,
    pub issuer: Option<String>,
    pub issuer_org: Option<String>,
    pub san: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub self_signed: bool,
    pub sha256: String,
    pub last_seen: i64,
}

/// A web endpoint of a device: landing page and, over TLS, its certificate.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WebServiceDto {
    pub port: u16,
    pub tls: bool,
    pub status: Option<i64>,
    pub title: Option<String>,
    pub server: Option<String>,
    pub favicon_mmh3: Option<i64>,
    pub last_seen: i64,
    pub cert: Option<CertDto>,
}

/// Web services and certificates, by device (one device if `id` is given).
fn load_services(
    c: &Connection,
    id: Option<&str>,
) -> anyhow::Result<HashMap<String, Vec<WebServiceDto>>> {
    let filter = if id.is_some() {
        "WHERE device_id = ?1"
    } else {
        "WHERE ?1 IS NULL"
    };
    let mut out: HashMap<String, Vec<WebServiceDto>> = HashMap::new();
    let mut st = c.prepare(&format!(
        "SELECT device_id, port, tls, status, title, server, favicon_mmh3, last_seen FROM web_services {filter} ORDER BY port"
    ))?;
    for row in st.query_map([id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            WebServiceDto {
                port: r.get(1)?,
                tls: r.get(2)?,
                status: r.get(3)?,
                title: r.get(4)?,
                server: r.get(5)?,
                favicon_mmh3: r.get(6)?,
                last_seen: r.get(7)?,
                cert: None,
            },
        ))
    })? {
        let (dev, s) = row?;
        out.entry(dev).or_default().push(s);
    }
    let mut st = c.prepare(&format!(
        "SELECT device_id, port, subject, subject_org, issuer, issuer_org, san, not_before, not_after,
           self_signed, sha256, last_seen FROM tls_certs {filter}"
    ))?;
    for row in st.query_map([id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, u16>(1)?,
            CertDto {
                subject: r.get(2)?,
                subject_org: r.get(3)?,
                issuer: r.get(4)?,
                issuer_org: r.get(5)?,
                san: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
                not_before: r.get(7)?,
                not_after: r.get(8)?,
                self_signed: r.get(9)?,
                sha256: r.get(10)?,
                last_seen: r.get(11)?,
            },
        ))
    })? {
        let (dev, port, cert) = row?;
        let list = out.entry(dev).or_default();
        match list.iter_mut().find(|s| s.port == port) {
            Some(s) => s.cert = Some(cert),
            None => list.push(WebServiceDto {
                port,
                tls: true,
                status: None,
                title: None,
                server: None,
                favicon_mmh3: None,
                last_seen: cert.last_seen,
                cert: Some(cert),
            }),
        }
    }
    Ok(out)
}

/// What the user wrote about a device. `approved: false` marks a device found since the last
/// review ("nouveau, non validé").
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize, PartialEq)]
pub struct Annotations {
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub critical: bool,
    #[serde(default)]
    pub approved: bool,
}

fn load_annotations(
    c: &Connection,
    id: Option<&str>,
) -> anyhow::Result<HashMap<String, Annotations>> {
    let sql = "SELECT device_id, notes, tags, owner, critical, approved FROM annotations";
    let map = |r: &Row| -> rusqlite::Result<(String, Annotations)> {
        Ok((
            r.get(0)?,
            Annotations {
                notes: r.get(1)?,
                tags: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                owner: r.get(3)?,
                critical: r.get(4)?,
                approved: r.get(5)?,
            },
        ))
    };
    let rows: Vec<(String, Annotations)> = match id {
        Some(id) => c
            .prepare(&format!("{sql} WHERE device_id = ?1"))?
            .query_map([id], map)?
            .collect::<Result<_, _>>()?,
        None => c
            .prepare(sql)?
            .query_map([], map)?
            .collect::<Result<_, _>>()?,
    };
    Ok(rows.into_iter().collect())
}

pub fn save_annotations(c: &Connection, id: &str, a: &Annotations, now: i64) -> anyhow::Result<()> {
    let mut tags: Vec<String> = a
        .tags
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    tags.sort();
    tags.dedup();
    c.execute(
        "INSERT INTO annotations (device_id, notes, tags, owner, critical, approved, updated)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(device_id) DO UPDATE SET notes = excluded.notes, tags = excluded.tags,
           owner = excluded.owner, critical = excluded.critical, approved = excluded.approved,
           updated = excluded.updated",
        rusqlite::params![
            id,
            a.notes.trim(),
            serde_json::to_string(&tags)?,
            a.owner.trim(),
            a.critical,
            a.approved,
            now
        ],
    )?;
    Ok(())
}

/// Marks every host as reviewed. Returns how many changed.
pub fn approve_all(c: &Connection, now: i64) -> anyhow::Result<usize> {
    c.execute(
        "INSERT INTO annotations (device_id, approved, updated)
         SELECT id, 1, ?1 FROM devices WHERE kind = 'host' AND id != 'self'
         ON CONFLICT(device_id) DO UPDATE SET approved = 1, updated = excluded.updated WHERE approved = 0",
        [now],
    )?;
    Ok(c.changes() as usize)
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceEvent {
    pub id: i64,
    pub device_id: String,
    pub ts: i64,
    pub kind: String,
    pub message: String,
    pub data: Value,
}

pub fn list_events(c: &Connection, device: &str, limit: i64) -> anyhow::Result<Vec<DeviceEvent>> {
    let mut st = c.prepare(
        "SELECT id, device_id, ts, kind, message, data FROM device_events WHERE device_id = ?1 ORDER BY ts DESC, id DESC LIMIT ?2",
    )?;
    let rows = st
        .query_map(rusqlite::params![device, limit], |r| {
            Ok(DeviceEvent {
                id: r.get(0)?,
                device_id: r.get(1)?,
                ts: r.get(2)?,
                kind: r.get(3)?,
                message: r.get(4)?,
                data: json_col(r.get(5)?, Value::Null),
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkDto {
    pub id: String,
    pub kind: String,
    pub name: Option<String>,
    pub cidr: Option<String>,
    pub driver: Option<String>,
    pub gateway: Option<String>,
    pub meta: Value,
    pub last_seen: i64,
    /// What the user expects of this network (critical, allowed DHCP servers).
    pub policy: NetworkPolicy,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Stats {
    pub devices: usize,
    pub hosts: usize,
    pub hosts_online: usize,
    pub containers: usize,
    pub containers_running: usize,
    pub networks: usize,
    pub interfaces: usize,
    pub open_ports: usize,
}

const DEVICE_COLS: &str = "id, kind, role, category, name, hostname, vendor, os, os_family, os_accuracy, \
     image, status, ports, meta, first_seen, last_seen, deep_scanned";

fn json_col(s: String, fallback: Value) -> Value {
    serde_json::from_str(&s).unwrap_or(fallback)
}

fn device_row(r: &Row) -> rusqlite::Result<DeviceDto> {
    Ok(DeviceDto {
        id: r.get(0)?,
        kind: r.get(1)?,
        role: r.get(2)?,
        category: r.get(3)?,
        name: r.get(4)?,
        hostname: r.get(5)?,
        vendor: r.get(6)?,
        os: r.get(7)?,
        os_family: r.get(8)?,
        os_accuracy: r.get(9)?,
        image: r.get(10)?,
        status: r.get(11)?,
        ports: json_col(r.get(12)?, Value::Array(vec![])),
        meta: json_col(r.get(13)?, Value::Object(Default::default())),
        first_seen: r.get(14)?,
        last_seen: r.get(15)?,
        deep_scanned: r.get(16)?,
        interfaces: Vec::new(),
        notes: Annotations::default(),
        health: DeviceHealth::default(),
        services: Vec::new(),
        announcements: Vec::new(),
        update: None,
    })
}

fn iface_row(r: &Row) -> rusqlite::Result<(String, InterfaceDto)> {
    let mac: Option<String> = r.get(5)?;
    Ok((
        r.get(0)?,
        InterfaceDto {
            id: r.get(1)?,
            network_id: r.get(2)?,
            ip: r.get(3)?,
            ipv6: r.get(4)?,
            randomized: mac.as_deref().is_some_and(crate::scan::arp::is_randomized),
            mac,
            vendor: r.get(6)?,
            iface: r.get(7)?,
            gateway: r.get(8)?,
            status: r.get(9)?,
            last_seen: r.get(10)?,
        },
    ))
}

const IFACE_COLS: &str =
    "device_id, id, network_id, ip, ipv6, mac, vendor, iface, gateway, status, last_seen";

/// Sorts IPv4 strings numerically (non-IPv4 last).
pub fn ip_sort_key(ip: Option<&str>) -> (u8, u32) {
    match ip.and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()) {
        Some(a) => (0, u32::from(a)),
        None => (1, 0),
    }
}

pub fn load_devices(c: &Connection) -> anyhow::Result<Vec<DeviceDto>> {
    let mut st = c.prepare(&format!("SELECT {DEVICE_COLS} FROM devices"))?;
    let mut devices: Vec<DeviceDto> = st.query_map([], device_row)?.collect::<Result<_, _>>()?;
    let mut st = c.prepare(&format!("SELECT {IFACE_COLS} FROM interfaces"))?;
    let mut by_dev: HashMap<String, Vec<InterfaceDto>> = HashMap::new();
    for row in st.query_map([], iface_row)? {
        let (dev, i) = row?;
        by_dev.entry(dev).or_default().push(i);
    }
    let mut notes = load_annotations(c, None)?;
    let mut health = alerts::device_health(c)?;
    let mut services = load_services(c, None)?;
    let mut announced = load_announcements(c, None)?;
    let checks = super::images::load(c)?;
    for d in &mut devices {
        d.update = image_key(d).and_then(|k| checks.get(&k).cloned());
        if let Some(a) = announced.remove(&d.id) {
            d.announcements = a;
        }
        if let Some(s) = services.remove(&d.id) {
            d.services = s;
        }
        if let Some(n) = notes.remove(&d.id) {
            d.notes = n;
        }
        if let Some(h) = health.remove(&d.id) {
            d.health = h;
        }
        if let Some(mut ifs) = by_dev.remove(&d.id) {
            ifs.sort_by(|a, b| {
                (&a.network_id, ip_sort_key(a.ip.as_deref()))
                    .cmp(&(&b.network_id, ip_sort_key(b.ip.as_deref())))
            });
            d.interfaces = ifs;
        }
    }
    devices.sort_by(|a, b| {
        let key = |d: &DeviceDto| {
            (
                d.kind.clone(),
                ip_sort_key(d.interfaces.first().and_then(|i| i.ip.as_deref())),
                d.id.clone(),
            )
        };
        key(a).cmp(&key(b))
    });
    Ok(devices)
}

pub fn get_device(c: &Connection, id: &str) -> anyhow::Result<Option<DeviceDto>> {
    let Some(mut d) = c
        .query_row(
            &format!("SELECT {DEVICE_COLS} FROM devices WHERE id = ?1"),
            [id],
            device_row,
        )
        .optional()?
    else {
        return Ok(None);
    };
    let mut st = c.prepare(&format!(
        "SELECT {IFACE_COLS} FROM interfaces WHERE device_id = ?1 ORDER BY network_id, id"
    ))?;
    d.interfaces = st
        .query_map([id], iface_row)?
        .map(|r| r.map(|(_, i)| i))
        .collect::<Result<_, _>>()?;
    if let Some(n) = load_annotations(c, Some(id))?.remove(id) {
        d.notes = n;
    }
    if let Some(h) = alerts::device_health(c)?.remove(id) {
        d.health = h;
    }
    if let Some(s) = load_services(c, Some(id))?.remove(id) {
        d.services = s;
    }
    if let Some(a) = load_announcements(c, Some(id))?.remove(id) {
        d.announcements = a;
    }
    if let Some(k) = image_key(&d) {
        d.update = super::images::load(c)?.remove(&k);
    }
    Ok(Some(d))
}

pub fn delete_device(c: &Connection, id: &str) -> anyhow::Result<bool> {
    Ok(c.execute("DELETE FROM devices WHERE id = ?1", [id])? > 0)
}

pub fn load_networks(c: &Connection) -> anyhow::Result<Vec<NetworkDto>> {
    let mut st = c.prepare(
        "SELECT id, kind, name, cidr, driver, gateway, meta, last_seen FROM networks ORDER BY kind DESC, id",
    )?;
    let rows = st
        .query_map([], |r| {
            Ok(NetworkDto {
                id: r.get(0)?,
                kind: r.get(1)?,
                name: r.get(2)?,
                cidr: r.get(3)?,
                driver: r.get(4)?,
                gateway: r.get(5)?,
                meta: json_col(r.get(6)?, Value::Object(Default::default())),
                last_seen: r.get(7)?,
                policy: NetworkPolicy::default(),
            })
        })?
        .collect::<Result<Vec<NetworkDto>, _>>()?;
    let mut policies = alerts::load_policies(c)?;
    let mut rows = rows;
    for n in &mut rows {
        if let Some(p) = policies.remove(&n.id) {
            n.policy = p;
        }
    }
    Ok(rows)
}

pub fn stats(devices: &[DeviceDto], networks: &[NetworkDto]) -> Stats {
    let mut s = Stats {
        devices: devices.len(),
        networks: networks.len(),
        ..Default::default()
    };
    for d in devices {
        s.interfaces += d.interfaces.len();
        s.open_ports += d.ports.as_array().map_or(0, Vec::len);
        if d.kind == "container" {
            s.containers += 1;
            if d.status == "running" {
                s.containers_running += 1;
            }
        } else {
            s.hosts += 1;
            if d.status == "online" {
                s.hosts_online += 1;
            }
        }
    }
    s
}

/// Online IPs to deep scan: hosts, plus containers when `with_containers`.
pub fn deep_targets(
    c: &Connection,
    with_containers: bool,
) -> anyhow::Result<Vec<std::net::Ipv4Addr>> {
    let mut st = c.prepare(
        // Containers of a remote daemon sit on bridges of another machine: not reachable, not
        // in scope. Host-mode interfaces carry the IP of their host, already a target.
        "SELECT DISTINCT i.ip FROM interfaces i JOIN devices d ON d.id = i.device_id
         WHERE i.status = 'online' AND i.ip IS NOT NULL
           AND i.network_id != 'docker:host' AND i.network_id NOT LIKE 'docker:%/host'
           AND (d.kind = 'host'
                OR (?1 AND (json_extract(d.meta, '$.docker_host') IS NULL
                            OR json_extract(d.meta, '$.docker_host.anchor') = 'self')))",
    )?;
    let mut ips: Vec<std::net::Ipv4Addr> = st
        .query_map([with_containers], |r| r.get::<_, String>(0))?
        .filter_map(|r| r.ok()?.parse().ok())
        .collect();
    ips.sort();
    Ok(ips)
}

/// Open ports of the device holding each IP (for the application probes).
pub fn ports_of_ips(
    c: &Connection,
    ips: &[std::net::Ipv4Addr],
) -> anyhow::Result<Vec<(std::net::Ipv4Addr, Vec<crate::scan::Port>)>> {
    let mut st = c.prepare(
        "SELECT d.ports FROM interfaces i JOIN devices d ON d.id = i.device_id
         WHERE i.ip = ?1 ORDER BY (i.status = 'online') DESC LIMIT 1",
    )?;
    let mut out = Vec::new();
    for ip in ips {
        let ports: Option<String> = st.query_row([ip.to_string()], |r| r.get(0)).optional()?;
        if let Some(p) = ports {
            out.push((*ip, serde_json::from_str(&p).unwrap_or_default()));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- export

#[derive(Debug, Clone, Serialize)]
pub struct ExportRow {
    pub device_id: String,
    pub kind: String,
    pub name: String,
    pub category: String,
    pub status: String,
    pub network: String,
    pub ip: String,
    pub mac: String,
    pub vendor_or_image: String,
    pub os: String,
    pub ports: String,
    pub last_seen: i64,
    pub owner: String,
    pub tags: String,
    pub critical: bool,
    pub notes: String,
}

/// One row per interface (devices without interface get a single row).
pub fn export_rows(devices: &[DeviceDto], networks: &[NetworkDto]) -> Vec<ExportRow> {
    let net_name: HashMap<&str, String> = networks
        .iter()
        .map(|n| {
            (
                n.id.as_str(),
                n.name
                    .clone()
                    .or_else(|| n.cidr.clone())
                    .unwrap_or_else(|| n.id.clone()),
            )
        })
        .collect();
    let mut out = Vec::new();
    for d in devices {
        let ports = d
            .ports
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|p| {
                        Some(format!("{}/{}", p.get("port")?, p.get("proto")?.as_str()?))
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let base = |i: Option<&InterfaceDto>| ExportRow {
            device_id: d.id.clone(),
            kind: d.kind.clone(),
            name: d.name.clone().unwrap_or_default(),
            category: d.category.clone().unwrap_or_default(),
            status: i
                .map(|i| i.status.clone())
                .unwrap_or_else(|| d.status.clone()),
            network: i
                .map(|i| {
                    net_name
                        .get(i.network_id.as_str())
                        .cloned()
                        .unwrap_or_default()
                })
                .unwrap_or_default(),
            ip: i.and_then(|i| i.ip.clone()).unwrap_or_default(),
            mac: i.and_then(|i| i.mac.clone()).unwrap_or_default(),
            vendor_or_image: d
                .image
                .clone()
                .or_else(|| d.vendor.clone())
                .unwrap_or_default(),
            os: d.os.clone().unwrap_or_default(),
            ports: ports.clone(),
            last_seen: i.map(|i| i.last_seen).unwrap_or(d.last_seen),
            owner: d.notes.owner.clone(),
            tags: d.notes.tags.join(" "),
            critical: d.notes.critical,
            notes: d.notes.notes.clone(),
        };
        if d.interfaces.is_empty() {
            out.push(base(None));
        } else {
            out.extend(d.interfaces.iter().map(|i| base(Some(i))));
        }
    }
    out
}

fn csv_field(s: &str) -> String {
    // Neutralise spreadsheet formula injection, then quote.
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) || s.starts_with('\'') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn to_csv(rows: &[ExportRow]) -> String {
    let mut out = String::from(
        "device_id,kind,name,category,status,network,ip,mac,vendor_or_image,os,ports,last_seen,owner,tags,critical,notes\n",
    );
    for r in rows {
        let cols = [
            &r.device_id,
            &r.kind,
            &r.name,
            &r.category,
            &r.status,
            &r.network,
            &r.ip,
            &r.mac,
            &r.vendor_or_image,
            &r.os,
            &r.ports,
        ];
        let line: Vec<String> = cols.iter().map(|c| csv_field(c)).collect();
        out.push_str(&line.join(","));
        out.push(',');
        out.push_str(&r.last_seen.to_string());
        for c in [
            &r.owner,
            &r.tags,
            &(if r.critical { "yes" } else { "" }).to_string(),
            &r.notes,
        ] {
            out.push(',');
            out.push_str(&csv_field(c));
        }
        out.push('\n');
    }
    out
}

/// `~/.ssh/config` entries for every host that runs Linux or answers on port 22.
/// `user` must already be validated (letters, digits, `._-`).
pub fn ssh_config(devices: &[DeviceDto], user: Option<&str>) -> String {
    let alias = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '-'
                }
            })
            .collect()
    };
    let mut out = String::from("# Généré par Constellation — hôtes Linux ou avec SSH ouvert.\n");
    let mut seen = HashSet::new();
    for d in devices
        .iter()
        .filter(|d| d.kind == "host" && d.role.as_deref() != Some("self"))
    {
        let ssh = d.ports.as_array().is_some_and(|a| {
            a.iter()
                .any(|p| p.get("port").and_then(Value::as_u64) == Some(22))
        });
        let linux = d
            .os_family
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case("linux"))
            || d.os
                .as_deref()
                .is_some_and(|o| o.to_ascii_lowercase().contains("linux"));
        if !ssh && !linux {
            continue;
        }
        let Some(ip) = d
            .interfaces
            .iter()
            .find(|i| i.status == "online")
            .or(d.interfaces.first())
            .and_then(|i| i.ip.clone())
        else {
            continue;
        };
        let mut name = alias(d.name.as_deref().unwrap_or(&ip));
        if !seen.insert(name.clone()) {
            name = format!("{name}-{}", ip.replace('.', "-"));
            seen.insert(name.clone());
        }
        out.push_str(&format!("\nHost {name}\n  HostName {ip}\n"));
        if let Some(u) = user {
            out.push_str(&format!("  User {u}\n"));
        }
        if !ssh {
            out.push_str("  # port 22 non vu lors du dernier scan approfondi\n");
        }
        let comment: Vec<String> = [d.notes.owner.clone(), d.notes.tags.join(" ")]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        if !comment.is_empty() {
            out.push_str(&format!("  # {}\n", comment.join(" · ").replace('\n', " ")));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::schema;

    fn db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        schema::configure(&c, false).unwrap();
        schema::migrate(&mut c).unwrap();
        c
    }

    #[test]
    fn logs_paging_and_levels() {
        let c = db();
        for i in 0..10 {
            let lvl = if i == 7 {
                "error"
            } else if i % 3 == 0 {
                "warn"
            } else {
                "info"
            };
            insert_log(&c, i, lvl, "system", &format!("m{i}")).unwrap();
        }
        let last3 = list_logs(&c, None, 3, None).unwrap();
        assert_eq!(
            last3.iter().map(|l| l.message.as_str()).collect::<Vec<_>>(),
            vec!["m7", "m8", "m9"]
        );
        let after = list_logs(&c, Some(8), 100, None).unwrap();
        assert_eq!(after.len(), 2);
        let warns = list_logs(&c, None, 100, Some("warn")).unwrap();
        assert!(warns.iter().all(|l| l.level != "info"));
        assert_eq!(warns.len(), 5); // 0,3,6,9 warn + 7 error
    }

    #[test]
    fn logs_are_trimmed() {
        let c = db();
        for i in 0..(MAX_LOGS + 250) {
            insert_log(&c, i, "info", "system", "x").unwrap();
        }
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM logs", [], |r| r.get(0))
            .unwrap();
        assert!(n <= MAX_LOGS + 100, "{n}");
    }

    #[test]
    fn scans_lifecycle() {
        let c = db();
        let id = insert_scan(&c, "fast", "manual", 10).unwrap();
        assert_eq!(running_scans(&c).unwrap().len(), 1);
        finish_scan(&c, id, "done", Some("ok"), None, 12).unwrap();
        assert!(running_scans(&c).unwrap().is_empty());
        assert_eq!(
            last_finished_scan(&c, "fast")
                .unwrap()
                .unwrap()
                .summary
                .as_deref(),
            Some("ok")
        );
        insert_scan(&c, "deep", "schedule", 13).unwrap();
        assert_eq!(interrupt_stale_scans(&c, 14).unwrap(), 1);
    }

    #[test]
    fn csv_escaping() {
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("=cmd()"), "\"'=cmd()\"");
        assert_eq!(csv_field("plain"), "plain");
    }
}
