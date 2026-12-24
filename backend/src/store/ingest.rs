//! Persists scanner results, applying the identity & merge rules of SPEC §4.

use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
};

use ipnet::Ipv4Net;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    classify,
    scan::{DeepResult, DockerResult, FastResult, LocalInfo, Port},
};

pub const SELF_ID: &str = "self";

pub fn subnet_network_id(net: &Ipv4Net) -> String {
    format!("subnet:{net}")
}

pub fn docker_network_id(name: &str) -> String {
    format!("docker:{name}")
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NewDevice {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub ip: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct FastSummary {
    pub online: usize,
    pub new_devices: Vec<NewDevice>,
    pub went_offline: usize,
    pub came_online: usize,
    pub purged: usize,
}

impl FastSummary {
    pub fn text(&self) -> String {
        format!(
            "{} en ligne, {} nouveau{}, {} hors ligne, {} de retour",
            self.online,
            self.new_devices.len(),
            if self.new_devices.len() > 1 { "x" } else { "" },
            self.went_offline,
            self.came_online
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct DeepSummary {
    pub devices: usize,
    pub ports: usize,
    pub unknown: usize,
}

impl DeepSummary {
    pub fn text(&self) -> String {
        format!(
            "{} appareil(s) analysé(s), {} port(s) ouvert(s)",
            self.devices, self.ports
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct DockerSummary {
    pub containers: usize,
    pub running: usize,
    pub networks: usize,
    pub new_devices: Vec<NewDevice>,
    pub removed: usize,
}

impl DockerSummary {
    pub fn text(&self) -> String {
        format!(
            "{} conteneur(s) dont {} actif(s), {} réseau(x), {} nouveau(x), {} supprimé(s)",
            self.containers,
            self.running,
            self.networks,
            self.new_devices.len(),
            self.removed
        )
    }
}

// ---------------------------------------------------------------- helpers

fn device_exists(tx: &Transaction, id: &str) -> rusqlite::Result<bool> {
    tx.query_row("SELECT 1 FROM devices WHERE id = ?1", [id], |_| Ok(()))
        .optional()
        .map(|o| o.is_some())
}

#[allow(clippy::too_many_arguments)]
fn upsert_network(
    tx: &Transaction,
    id: &str,
    kind: &str,
    name: Option<&str>,
    cidr: Option<&str>,
    driver: Option<&str>,
    gateway: Option<&str>,
    meta: &Value,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO networks (id, kind, name, cidr, driver, gateway, meta, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(id) DO UPDATE SET
           kind = excluded.kind,
           name = COALESCE(excluded.name, networks.name),
           cidr = COALESCE(excluded.cidr, networks.cidr),
           driver = COALESCE(excluded.driver, networks.driver),
           gateway = COALESCE(excluded.gateway, networks.gateway),
           meta = excluded.meta,
           last_seen = excluded.last_seen",
        params![id, kind, name, cidr, driver, gateway, meta.to_string(), now],
    )?;
    Ok(())
}

struct IfaceIn<'a> {
    device: &'a str,
    network: &'a str,
    ip: Option<&'a str>,
    ipv6: Option<&'a str>,
    mac: Option<&'a str>,
    vendor: Option<&'a str>,
    iface: Option<&'a str>,
    gateway: Option<&'a str>,
    status: &'a str,
}

/// Inserts or updates the (device, network, ip) interface. Returns its previous status.
fn upsert_iface(tx: &Transaction, i: &IfaceIn, now: i64) -> rusqlite::Result<Option<String>> {
    let prev: Option<(i64, String)> = tx
        .query_row(
            "SELECT id, status FROM interfaces WHERE device_id = ?1 AND network_id = ?2 AND ip IS ?3",
            params![i.device, i.network, i.ip],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match &prev {
        Some((id, _)) => {
            tx.execute(
                "UPDATE interfaces SET ipv6 = COALESCE(?2, ipv6), mac = COALESCE(?3, mac),
                   vendor = COALESCE(?4, vendor), iface = COALESCE(?5, iface),
                   gateway = COALESCE(?6, gateway), status = ?7, last_seen = ?8 WHERE id = ?1",
                params![
                    id, i.ipv6, i.mac, i.vendor, i.iface, i.gateway, i.status, now
                ],
            )?;
        }
        None => {
            tx.execute(
                "INSERT INTO interfaces (device_id, network_id, ip, ipv6, mac, vendor, iface, gateway, status, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![i.device, i.network, i.ip, i.ipv6, i.mac, i.vendor, i.iface, i.gateway, i.status, now],
            )?;
        }
    }
    Ok(prev.map(|(_, s)| s))
}

fn upsert_host(
    tx: &Transaction,
    id: &str,
    hostname: Option<&str>,
    vendor: Option<&str>,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO devices (id, kind, hostname, vendor, status, first_seen, last_seen)
         VALUES (?1, 'host', ?2, ?3, 'online', ?4, ?4)
         ON CONFLICT(id) DO UPDATE SET
           hostname = COALESCE(excluded.hostname, devices.hostname),
           vendor = COALESCE(excluded.vendor, devices.vendor),
           last_seen = excluded.last_seen",
        params![id, hostname, vendor, now],
    )?;
    Ok(())
}

fn upsert_self(tx: &Transaction, hostname: Option<&str>, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO devices (id, kind, role, hostname, status, first_seen, last_seen)
         VALUES ('self', 'host', 'self', ?1, 'online', ?2, ?2)
         ON CONFLICT(id) DO UPDATE SET role = 'self',
           hostname = COALESCE(excluded.hostname, devices.hostname),
           status = 'online', last_seen = excluded.last_seen",
        params![hostname, now],
    )?;
    Ok(())
}

/// Rule 1: moves os, ports, first_seen (and deep scan info) from `from` into `to`, then deletes `from`.
fn merge_into(tx: &Transaction, from: &str, to: &str) -> rusqlite::Result<()> {
    type Row = (
        Option<String>,
        Option<String>,
        Option<i64>,
        String,
        i64,
        Option<i64>,
        Option<String>,
    );
    let row: Option<Row> = tx
        .query_row(
            "SELECT os, os_family, os_accuracy, ports, first_seen, deep_scanned, hostname FROM devices WHERE id = ?1",
            [from],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?;
    let Some((os, fam, acc, ports, first_seen, deep, hostname)) = row else {
        return Ok(());
    };
    tx.execute(
        "UPDATE devices SET
           os = COALESCE(os, ?1), os_family = COALESCE(os_family, ?2), os_accuracy = COALESCE(os_accuracy, ?3),
           ports = CASE WHEN ports = '[]' THEN ?4 ELSE ports END,
           first_seen = MIN(first_seen, ?5),
           deep_scanned = COALESCE(deep_scanned, ?6),
           hostname = COALESCE(hostname, ?7)
         WHERE id = ?8",
        params![os, fam, acc, ports, first_seen, deep, hostname, to],
    )?;
    tx.execute("DELETE FROM devices WHERE id = ?1", [from])?;
    Ok(())
}

/// IPs and MACs currently owned by containers (rule 6).
fn container_identities(tx: &Transaction) -> rusqlite::Result<(HashSet<String>, HashSet<String>)> {
    let mut st = tx.prepare(
        "SELECT i.ip, i.mac FROM interfaces i JOIN devices d ON d.id = i.device_id WHERE d.kind = 'container'",
    )?;
    let mut ips = HashSet::new();
    let mut macs = HashSet::new();
    for row in st.query_map([], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?,
            r.get::<_, Option<String>>(1)?,
        ))
    })? {
        let (ip, mac) = row?;
        ips.extend(ip);
        macs.extend(mac);
    }
    Ok((ips, macs))
}

/// Days of per-device history kept.
const EVENT_RETENTION_DAYS: i64 = 90;

/// Appends one entry to a device's history (`device_events`).
pub(crate) fn event(
    tx: &Transaction,
    device: &str,
    now: i64,
    kind: &str,
    message: &str,
    data: Value,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO device_events (device_id, ts, kind, message, data) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![device, now, kind, message, data.to_string()],
    )?;
    Ok(())
}

fn online_hosts(tx: &Transaction) -> rusqlite::Result<HashSet<String>> {
    let mut st = tx.prepare("SELECT id FROM devices WHERE kind = 'host' AND status = 'online'")?;
    let rows = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Rule 10: a host is online if at least one interface is online.
fn recompute_host_status(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE devices SET status = CASE WHEN EXISTS (
             SELECT 1 FROM interfaces i WHERE i.device_id = devices.id AND i.status = 'online')
           THEN 'online' ELSE 'offline' END
         WHERE kind = 'host' AND id != 'self'",
        [],
    )?;
    Ok(())
}

fn purge_hostless(tx: &Transaction) -> rusqlite::Result<usize> {
    tx.execute(
        "DELETE FROM devices WHERE kind = 'host' AND id != 'self'
           AND NOT EXISTS (SELECT 1 FROM interfaces i WHERE i.device_id = devices.id)",
        [],
    )
}

/// Rule 9.
fn set_gateway(tx: &Transaction, gw: Option<Ipv4Addr>) -> rusqlite::Result<()> {
    tx.execute("UPDATE devices SET role = NULL WHERE role = 'gateway'", [])?;
    if let Some(gw) = gw {
        tx.execute(
            "UPDATE devices SET role = 'gateway' WHERE kind = 'host' AND id != 'self'
               AND id IN (SELECT device_id FROM interfaces WHERE ip = ?1)",
            [gw.to_string()],
        )?;
    }
    Ok(())
}

fn short_hostname(h: &str) -> &str {
    if h.parse::<Ipv4Addr>().is_ok() {
        return h;
    }
    h.split('.').next().filter(|s| !s.is_empty()).unwrap_or(h)
}

/// Past this, an average between two readings says nothing about the present.
const RATE_WINDOW: i64 = 3600;

/// Average throughput (bit/s) of a client and of each port, from the byte counters of two readings.
/// A counter that went back, or that started between the two, gives none.
fn add_rates(old: &serde_json::Map<String, Value>, new: &mut serde_json::Map<String, Value>) {
    let int = |m: &serde_json::Map<String, Value>, k: &str| m.get(k).and_then(Value::as_i64);
    let (Some(t0), Some(t1)) = (int(old, "read_at"), int(new, "read_at")) else {
        return;
    };
    let secs = t1 - t0;
    if !(1..=RATE_WINDOW).contains(&secs) || int(new, "uptime").is_some_and(|up| up < secs) {
        return;
    }
    let rate = |old: &serde_json::Map<String, Value>, new: &mut serde_json::Map<String, Value>| {
        for (count, speed) in [("down_bytes", "down"), ("up_bytes", "up")] {
            if let (Some(a), Some(b)) = (int(old, count), int(new, count))
                && b >= a
            {
                let bits = i128::from(b - a) * 8 / i128::from(secs);
                new.insert(speed.into(), json!(i64::try_from(bits).unwrap_or(i64::MAX)));
            }
        }
    };
    rate(old, new);
    let before = old.get("ports").and_then(Value::as_array);
    let ports = new.get_mut("ports").and_then(Value::as_array_mut);
    for p in ports.into_iter().flatten().filter_map(Value::as_object_mut) {
        let same = before
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .find(|o| o.get("port") == p.get("port"));
        if let Some(o) = same {
            rate(o, p);
        }
    }
}

/// Stores each controller record in `meta.l2` of the host with that MAC (uplink, port, SSID,
/// signal…). A host the controller still lists gets its new record, except a silent device that
/// lost its uplink (disconnected AP): it keeps the old uplink, marked `stale`. A host the
/// controller no longer lists loses its record if it still answers; if it is silent too, its last
/// known connection is kept, marked `stale` and offline.
///
/// Equipment whose ports or radios could not be read this time keeps the last ones, with their date.
fn apply_l2(tx: &Transaction, l2: &[crate::scan::omada::L2Info]) -> rusqlite::Result<()> {
    let by_id: HashMap<String, &crate::scan::omada::L2Info> =
        l2.iter().map(|e| (format!("mac:{}", e.mac), e)).collect();
    let rows: Vec<(String, String, bool)> = tx
        .prepare(
            "SELECT id, meta,
               EXISTS (SELECT 1 FROM interfaces i WHERE i.device_id = devices.id AND i.status = 'online')
             FROM devices WHERE kind = 'host' AND id != 'self'",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (id, meta, answers) in rows {
        let mut m: Value = serde_json::from_str(&meta).unwrap_or_else(|_| json!({}));
        if !m.is_object() {
            m = json!({});
        }
        let old_l2 = m.get("l2").cloned();
        let mut next = by_id.get(&id).and_then(|e| serde_json::to_value(e).ok());
        if let Some(Value::Object(obj)) = next.as_mut() {
            let old = old_l2.as_ref().and_then(Value::as_object);
            let lost_uplink = !answers
                && obj.get("online") == Some(&Value::Bool(false))
                && !obj.contains_key("uplink_mac")
                && old.is_some_and(|o| o.contains_key("uplink_mac"));
            if lost_uplink && let Some(old) = old {
                for k in ["uplink_mac", "uplink_name", "uplink_port"] {
                    if let Some(v) = old.get(k) {
                        obj.insert(k.into(), v.clone());
                    }
                }
                obj.insert("stale".into(), Value::Bool(true));
            }
            if let Some(old) = old {
                if obj.contains_key("read_at") {
                    add_rates(old, obj);
                } else {
                    for k in ["ports", "radios", "read_at"] {
                        if let Some(v) = old.get(k) {
                            obj.insert(k.into(), v.clone());
                        }
                    }
                }
            }
        } else if !answers {
            next = old_l2;
            if let Some(Value::Object(obj)) = next.as_mut() {
                obj.insert("stale".into(), Value::Bool(true));
                obj.insert("online".into(), Value::Bool(false));
                for k in ["signal", "rssi", "clients", "cpu", "mem", "down", "up"] {
                    obj.remove(k);
                }
            } else {
                next = None;
            }
        }
        if m.get("l2") == next.as_ref() {
            continue;
        }
        if let Some(obj) = m.as_object_mut() {
            match next {
                Some(v) => obj.insert("l2".into(), v),
                None => obj.remove("l2"),
            };
        }
        tx.execute(
            "UPDATE devices SET meta = ?2 WHERE id = ?1",
            params![id, m.to_string()],
        )?;
    }
    Ok(())
}

/// Flags `meta.proxy_arp` (number of IPs answered for) on the device owning each Proxy-ARP MAC,
/// and clears it elsewhere.
fn mark_proxy_arp(tx: &Transaction, proxy: &HashMap<String, usize>) -> rusqlite::Result<()> {
    let flagged: Vec<String> = tx
        .prepare("SELECT id FROM devices WHERE json_extract(meta, '$.proxy_arp') IS NOT NULL")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for id in flagged {
        let keep = id
            .strip_prefix("mac:")
            .is_some_and(|m| proxy.contains_key(m));
        if !keep {
            tx.execute(
                "UPDATE devices SET meta = json_remove(meta, '$.proxy_arp') WHERE id = ?1",
                [&id],
            )?;
        }
    }
    for (mac, n) in proxy {
        tx.execute(
            "UPDATE devices SET meta = json_set(meta, '$.proxy_arp', ?2) WHERE id = ?1",
            params![format!("mac:{mac}"), *n as i64],
        )?;
    }
    Ok(())
}

/// What hosts announce about themselves (mDNS / SSDP), reduced to what naming and
/// classification need.
#[derive(Default)]
struct Announced {
    services: Vec<String>,
    models: Vec<String>,
    name: Option<(u8, String)>,
}

/// Service types whose instance name is not a human name (host names, MAC addresses, UUIDs).
const UNNAMED_SERVICES: &[&str] = &[
    "_device-info._tcp",
    "_workstation._tcp",
    "_sleep-proxy._udp",
    "_googlecast._tcp",
    "_raop._tcp",
    "_matter._tcp",
    "_matterc._udp",
    "_ssh._tcp",
    "_sftp-ssh._tcp",
];

fn load_announced(tx: &Transaction) -> rusqlite::Result<HashMap<String, Announced>> {
    let mut out: HashMap<String, Announced> = HashMap::new();
    let mut st = tx.prepare(
        "SELECT device_id, proto, service, instance, data FROM announcements
         ORDER BY device_id, proto, service, instance",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    for row in rows {
        let (dev, proto, service, instance, data) = row?;
        let fields: HashMap<String, String> = serde_json::from_str(&data).unwrap_or_default();
        let a = out.entry(dev).or_default();
        for k in [
            "md",
            "model",
            "ty",
            "product",
            "manufacturer",
            "usb_mfg",
            "usb_mdl",
            "vendor",
            "model_name",
        ] {
            if let Some(v) = fields.get(k) {
                a.models.push(v.clone());
            }
        }
        // Lower rank wins: UPnP friendly name, then a cast name, then a service instance.
        let candidate = if let Some(n) = fields.get("friendly_name") {
            Some((0, n.clone()))
        } else if let Some(n) = fields.get("fn") {
            Some((1, n.clone()))
        } else if proto == "mdns"
            && !instance.is_empty()
            && !UNNAMED_SERVICES.contains(&service.as_str())
        {
            Some((2, instance))
        } else {
            None
        };
        if let Some(c) = candidate
            && a.name.as_ref().is_none_or(|n| c.0 < n.0)
        {
            a.name = Some((c.0, c.1.chars().take(64).collect()));
        }
        a.services.push(service);
    }
    Ok(out)
}

/// Recomputes display name and category of every host.
/// Stores the ports this machine listens on in its own device (`meta.listeners`).
pub fn set_listeners(
    c: &mut rusqlite::Connection,
    list: &[crate::scan::listeners::Listener],
    now: i64,
) -> anyhow::Result<()> {
    c.execute(
        "UPDATE devices SET meta = json_set(COALESCE(meta, '{}'), '$.listeners', json(?1),
           '$.listeners_at', ?2) WHERE id = ?3",
        params![serde_json::to_string(list)?, now, SELF_ID],
    )?;
    Ok(())
}

pub(super) fn refresh_derived(tx: &Transaction) -> rusqlite::Result<()> {
    type Row = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    );
    let rows: Vec<Row> = {
        let mut st = tx.prepare(
            "SELECT d.id, d.role, d.hostname, d.vendor, d.os, d.os_family, d.ports, d.name, d.category,
               (SELECT i.ip FROM interfaces i WHERE i.device_id = d.id AND i.ip IS NOT NULL
                ORDER BY (i.status = 'online') DESC, i.id LIMIT 1), d.meta
             FROM devices d WHERE d.kind = 'host'",
        )?;
        st.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
                r.get(10)?,
            ))
        })?
        .collect::<Result<_, _>>()?
    };
    let announced = load_announced(tx)?;
    for (id, role, hostname, vendor, os, os_family, ports, old_name, old_cat, ip, meta) in rows {
        let ann = announced.get(&id);
        // The Omada controller knows its own equipment for sure.
        let meta: Value = serde_json::from_str(&meta).unwrap_or(Value::Null);
        let l2_role = meta
            .pointer("/l2/role")
            .and_then(Value::as_str)
            .map(String::from)
            // A Proxy-ARP device routes for the IPs it answers for.
            .or_else(|| meta.get("proxy_arp").map(|_| "gateway".to_string()));
        let ports: Vec<u16> = serde_json::from_str::<Vec<Port>>(&ports)
            .map(|v| v.into_iter().map(|p| p.port).collect())
            .unwrap_or_default();
        let name = match role.as_deref() {
            Some("self") => hostname
                .clone()
                .or(ip.clone())
                .unwrap_or_else(|| "Cette machine".into()),
            _ => hostname
                .as_deref()
                .map(|h| short_hostname(h).to_string())
                .or_else(|| ann.and_then(|a| a.name.as_ref()).map(|n| n.1.clone()))
                .or(ip)
                .unwrap_or_else(|| id.clone()),
        };
        let category = if role.as_deref() == Some("self") {
            "server"
        } else if let Some(c) = l2_role.as_deref().and_then(|r| match r {
            "gateway" => Some("router"),
            "switch" => Some("switch"),
            "ap" => Some("ap"),
            _ => None,
        }) {
            c
        } else {
            classify::classify(&classify::Input {
                role: role.as_deref(),
                ports: &ports,
                vendor: vendor.as_deref(),
                os: os.as_deref(),
                os_family: os_family.as_deref(),
                hint: ann.and_then(|a| {
                    let services: Vec<&str> = a.services.iter().map(String::as_str).collect();
                    let models: Vec<&str> = a.models.iter().map(String::as_str).collect();
                    classify::announce_hint(&services, &models)
                }),
            })
            .as_str()
        };
        if old_name.as_deref() != Some(name.as_str()) || old_cat.as_deref() != Some(category) {
            tx.execute(
                "UPDATE devices SET name = ?2, category = ?3 WHERE id = ?1",
                params![id, name, category],
            )?;
        }
    }
    Ok(())
}

/// Inventory device running a remote Docker daemon: matched on the IP or host name of its URL,
/// then on its public host name.
fn docker_anchor(
    tx: &Transaction,
    host: &crate::config::DockerHost,
) -> rusqlite::Result<Option<String>> {
    for name in [host.url_host(), host.public_hostname.as_deref()]
        .into_iter()
        .flatten()
    {
        let found = if name.parse::<Ipv4Addr>().is_ok() {
            tx.query_row(
                "SELECT i.device_id FROM interfaces i JOIN devices d ON d.id = i.device_id
                 WHERE i.ip = ?1 AND d.kind = 'host'
                 ORDER BY (i.status = 'online') DESC, i.last_seen DESC LIMIT 1",
                [name],
                |r| r.get(0),
            )
            .optional()?
        } else {
            tx.query_row(
                "SELECT id FROM devices WHERE kind = 'host'
                   AND (lower(hostname) = lower(?1) OR lower(hostname) LIKE lower(?1) || '.%'
                        OR lower(name) = lower(?1))
                 ORDER BY last_seen DESC LIMIT 1",
                [name],
                |r| r.get(0),
            )
            .optional()?
        };
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

fn device_name(tx: &Transaction, id: &str) -> rusqlite::Result<String> {
    tx.query_row(
        "SELECT COALESCE(name, id) FROM devices WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
    .optional()
    .map(|o| o.unwrap_or_else(|| id.to_string()))
}

/// Most specific subnet containing `ip`.
fn best_subnet(subnets: &[Ipv4Net], ip: Ipv4Addr) -> Option<Ipv4Net> {
    subnets
        .iter()
        .filter(|n| n.contains(&ip))
        .max_by_key(|n| n.prefix_len())
        .copied()
}

// ---------------------------------------------------------------- fast

pub fn ingest_fast(
    conn: &mut rusqlite::Connection,
    r: &FastResult,
    now: i64,
    stale_days: u64,
) -> anyhow::Result<FastSummary> {
    let tx = conn.transaction()?;
    let before_online = online_hosts(&tx)?;
    // The very first discovery is the baseline: what is there is known, not "new".
    let first_run: bool = tx.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM devices WHERE kind = 'host' AND id != 'self')",
        [],
        |r| r.get(0),
    )?;
    let gw = r.local.gateway;

    // Networks being scanned; subnet networks no longer configured are dropped (cascade).
    let scanned: Vec<String> = r.subnets.iter().map(subnet_network_id).collect();
    for net in &r.subnets {
        let name = r
            .local
            .ifaces
            .iter()
            .find(|i| net.contains(&i.ip))
            .map(|i| i.name.clone());
        let gateway = gw.filter(|g| net.contains(g)).map(|g| g.to_string());
        upsert_network(
            &tx,
            &subnet_network_id(net),
            "subnet",
            name.as_deref(),
            Some(&net.to_string()),
            None,
            gateway.as_deref(),
            &json!({}),
            now,
        )?;
    }
    {
        let existing: Vec<String> = tx
            .prepare("SELECT id FROM networks WHERE kind = 'subnet'")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for id in existing.iter().filter(|id| !scanned.contains(id)) {
            tx.execute("DELETE FROM networks WHERE id = ?1", [id])?;
        }
    }

    // Rule 4: the scanning machine.
    upsert_self(&tx, r.local.hostname.as_deref(), now)?;
    let mut self_keep: HashSet<(String, String)> = HashSet::new();
    for li in &r.local.ifaces {
        let Some(net) = best_subnet(&r.subnets, li.ip) else {
            continue;
        };
        let (net_id, ip) = (subnet_network_id(&net), li.ip.to_string());
        let gateway = gw.filter(|g| net.contains(g)).map(|g| g.to_string());
        upsert_iface(
            &tx,
            &IfaceIn {
                device: SELF_ID,
                network: &net_id,
                ip: Some(&ip),
                ipv6: None,
                mac: li.mac.as_deref(),
                vendor: None,
                iface: Some(&li.name),
                gateway: gateway.as_deref(),
                status: "online",
            },
            now,
        )?;
        self_keep.insert((net_id, ip));
    }
    {
        let rows: Vec<(i64, String, Option<String>)> = tx
            .prepare(
                "SELECT i.id, i.network_id, i.ip FROM interfaces i JOIN networks n ON n.id = i.network_id
                 WHERE i.device_id = 'self' AND n.kind = 'subnet'",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        for (id, net, ip) in rows {
            if !self_keep.contains(&(net, ip.unwrap_or_default())) {
                tx.execute("DELETE FROM interfaces WHERE id = ?1", [id])?;
            }
        }
    }
    let self_ips: HashSet<Ipv4Addr> = r
        .local
        .all_ips
        .iter()
        .copied()
        .chain(r.local.ifaces.iter().map(|i| i.ip))
        .collect();
    let self_macs: HashSet<&str> = r
        .local
        .ifaces
        .iter()
        .filter_map(|i| i.mac.as_deref())
        .collect();

    // Rule 6: the Docker scan is authoritative for containers.
    let (ctr_ips, ctr_macs) = container_identities(&tx)?;

    let mut summary = FastSummary::default();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut seen_by: HashMap<(String, String), HashSet<String>> = HashMap::new();
    let mut new_ids: Vec<(String, String)> = Vec::new();
    // A MAC answering for many IPs (router, Wi-Fi extender doing MAC NAT) identifies none of
    // them, except the gateway's own IP.
    let proxy = crate::scan::arp::proxy_arp_macs(&r.hosts);
    let proxy_ids: HashSet<String> = proxy.keys().map(|m| format!("mac:{m}")).collect();

    for obs in &r.hosts {
        let ip = obs.ip.to_string();
        if self_ips.contains(&obs.ip) || obs.mac.as_deref().is_some_and(|m| self_macs.contains(m)) {
            continue;
        }
        if ctr_ips.contains(&ip) || obs.mac.as_ref().is_some_and(|m| ctr_macs.contains(m)) {
            continue;
        }
        let Some(net) = best_subnet(&r.subnets, obs.ip) else {
            continue;
        };
        let net_id = subnet_network_id(&net);

        let id_mac = obs
            .mac
            .as_ref()
            .filter(|m| !proxy.contains_key(*m) || gw == Some(obs.ip));
        let (dev_id, is_new) = match id_mac {
            // Rule 1
            Some(mac) => {
                let id = format!("mac:{mac}");
                let existed = device_exists(&tx, &id)?;
                upsert_host(
                    &tx,
                    &id,
                    obs.hostname.as_deref(),
                    obs.vendor.as_deref(),
                    now,
                )?;
                let ip_id = format!("ip:{ip}");
                let merged = device_exists(&tx, &ip_id)?;
                if merged {
                    merge_into(&tx, &ip_id, &id)?;
                }
                (id, !existed && !merged)
            }
            // Rule 2 — but keep a device already known at this IP (e.g. MAC-less non-root scan).
            None => {
                let known: Option<String> = tx
                    .query_row(
                        "SELECT i.device_id FROM interfaces i JOIN devices d ON d.id = i.device_id
                         WHERE i.network_id = ?1 AND i.ip = ?2 AND d.kind = 'host' AND d.id != 'self'
                         ORDER BY i.last_seen DESC LIMIT 1",
                        params![net_id, ip],
                        |r| r.get(0),
                    )
                    .optional()?
                    .filter(|k| !proxy_ids.contains(k));
                let id = known.unwrap_or_else(|| format!("ip:{ip}"));
                let existed = device_exists(&tx, &id)?;
                upsert_host(
                    &tx,
                    &id,
                    obs.hostname.as_deref(),
                    obs.vendor.as_deref(),
                    now,
                )?;
                (id, !existed)
            }
        };
        // History: this IP is new for this device and belonged to another one before.
        let had_ip: bool = tx
            .query_row(
                "SELECT 1 FROM interfaces WHERE device_id = ?1 AND network_id = ?2 AND ip = ?3",
                params![dev_id, net_id, ip],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !had_ip {
            let previous: Option<String> = tx
                .query_row(
                    "SELECT i.device_id FROM interfaces i JOIN devices d ON d.id = i.device_id
                     WHERE i.network_id = ?1 AND i.ip = ?2 AND i.device_id != ?3 AND d.kind = 'host'
                     ORDER BY i.last_seen DESC LIMIT 1",
                    params![net_id, ip, dev_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(prev) = previous {
                let (pn, dn) = (
                    device_name(&tx, &prev)?,
                    obs.hostname.clone().unwrap_or_else(|| dev_id.clone()),
                );
                event(
                    &tx,
                    &dev_id,
                    now,
                    "ip_reassigned",
                    &format!("A pris l’IP {ip}, qui appartenait à {pn}"),
                    json!({ "ip": ip, "from": prev }),
                )?;
                event(
                    &tx,
                    &prev,
                    now,
                    "ip_reassigned",
                    &format!("Son IP {ip} est passée à {dn}"),
                    json!({ "ip": ip, "to": dev_id }),
                )?;
            }
        }
        upsert_iface(
            &tx,
            &IfaceIn {
                device: &dev_id,
                network: &net_id,
                ip: Some(&ip),
                ipv6: None,
                mac: obs.mac.as_deref(),
                vendor: obs.vendor.as_deref(),
                iface: None,
                gateway: None,
                status: "online",
            },
            now,
        )?;
        if let Some(mac) = id_mac {
            tx.execute(
                "INSERT INTO mac_identities (mac, device_id, randomized, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT(mac) DO UPDATE SET device_id = excluded.device_id, last_seen = excluded.last_seen",
                params![mac, dev_id, crate::scan::arp::is_randomized(mac), now],
            )?;
        }
        if is_new {
            new_ids.push((dev_id.clone(), ip.clone()));
        }
        seen.insert((dev_id.clone(), net_id.clone(), ip.clone()));
        seen_by.entry((dev_id, net_id)).or_default().insert(ip);
    }

    // Rule 7a: DHCP lease change — drop the old IP of a device seen under another IP.
    for ((dev, net), ips) in &seen_by {
        let rows: Vec<(i64, Option<String>)> = tx
            .prepare("SELECT id, ip FROM interfaces WHERE device_id = ?1 AND network_id = ?2")?
            .query_map(params![dev, net], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        for (id, ip) in rows {
            if !ip.as_ref().is_some_and(|ip| ips.contains(ip)) {
                tx.execute("DELETE FROM interfaces WHERE id = ?1", [id])?;
                if let Some(old) = ip {
                    let mut new: Vec<&String> = ips.iter().collect();
                    new.sort();
                    let new = new
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    event(
                        &tx,
                        dev,
                        now,
                        "ip_change",
                        &format!("IP changée : {old} → {new}"),
                        json!({ "from": old, "to": new }),
                    )?;
                }
            }
        }
    }

    // Rule 7b: everything else on the scanned subnets that was not seen goes offline.
    {
        let rows: Vec<(i64, String, String, Option<String>)> = tx
            .prepare(
                "SELECT i.id, i.device_id, i.network_id, i.ip FROM interfaces i JOIN devices d ON d.id = i.device_id
                 WHERE d.kind = 'host' AND d.id != 'self' AND i.status = 'online'",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<_, _>>()?;
        for (id, dev, net, ip) in rows {
            if scanned.contains(&net) && !seen.contains(&(dev, net, ip.unwrap_or_default())) {
                tx.execute(
                    "UPDATE interfaces SET status = 'offline' WHERE id = ?1",
                    [id],
                )?;
            }
        }
    }

    // Rule 7c: purge stale offline interfaces, then hosts left without interface.
    let cutoff = now - (stale_days as i64) * 86_400;
    tx.execute(
        "DELETE FROM interfaces WHERE status = 'offline' AND last_seen < ?1
           AND device_id IN (SELECT id FROM devices WHERE kind = 'host' AND id != 'self')",
        [cutoff],
    )?;
    summary.purged = purge_hostless(&tx)?;

    if r.l2_ok {
        apply_l2(&tx, &r.l2)?;
    }
    mark_proxy_arp(&tx, &proxy)?;
    set_gateway(&tx, gw)?;
    recompute_host_status(&tx)?;
    refresh_derived(&tx)?;

    let after_online = online_hosts(&tx)?;
    let new_set: HashSet<&String> = new_ids.iter().map(|(id, _)| id).collect();
    for id in before_online.difference(&after_online) {
        event(&tx, id, now, "offline", "Ne répond plus", json!({}))?;
    }
    for id in after_online
        .difference(&before_online)
        .filter(|id| !new_set.contains(id) && id.as_str() != SELF_ID)
    {
        event(&tx, id, now, "online", "De nouveau en ligne", json!({}))?;
    }
    for (id, ip) in &new_ids {
        event(
            &tx,
            id,
            now,
            "new",
            &format!("Découvert avec l’IP {ip}"),
            json!({ "ip": ip }),
        )?;
        if first_run {
            tx.execute(
                "INSERT OR IGNORE INTO annotations (device_id, approved, updated) VALUES (?1, 1, ?2)",
                params![id, now],
            )?;
        }
    }
    tx.execute(
        "DELETE FROM device_events WHERE ts < ?1",
        [now - EVENT_RETENTION_DAYS * 86_400],
    )?;
    super::monitor::record(&tx, &r.hosts, now)?;
    summary.online = after_online.len();
    summary.went_offline = before_online.difference(&after_online).count();
    summary.came_online = after_online
        .difference(&before_online)
        .filter(|id| !new_set.contains(id) && id.as_str() != SELF_ID)
        .count();
    for (id, ip) in new_ids {
        if device_exists(&tx, &id)? {
            let name = device_name(&tx, &id)?;
            summary.new_devices.push(NewDevice {
                id,
                kind: "host".into(),
                name,
                ip: Some(ip),
            });
        }
    }
    tx.commit()?;
    Ok(summary)
}

// ---------------------------------------------------------------- deep

/// `run_started`: start of the deep scan this batch belongs to. Ports found earlier in the
/// same run (another IP of the same device, in another batch) are merged, not overwritten.
pub fn ingest_deep(
    conn: &mut rusqlite::Connection,
    r: &DeepResult,
    now: i64,
    run_started: i64,
) -> anyhow::Result<DeepSummary> {
    let tx = conn.transaction()?;
    struct Acc {
        kind: String,
        ports: Vec<Port>,
        os: Option<crate::scan::OsGuess>,
        hostname: Option<String>,
        vendor: Option<String>,
    }
    let mut acc: HashMap<String, Acc> = HashMap::new();
    let mut summary = DeepSummary::default();

    for h in &r.hosts {
        let ip = h.obs.ip.to_string();
        let by_mac: Option<(String, String)> = match &h.obs.mac {
            Some(mac) => tx
                .query_row(
                    "SELECT id, kind FROM devices WHERE id = ?1",
                    [format!("mac:{mac}")],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?,
            None => None,
        };
        let found = match by_mac {
            Some(f) => Some(f),
            None => tx
                .query_row(
                    "SELECT d.id, d.kind FROM interfaces i JOIN devices d ON d.id = i.device_id WHERE i.ip = ?1
                     ORDER BY (i.status = 'online') DESC, i.last_seen DESC LIMIT 1",
                    [&ip],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?,
        };
        let Some((id, kind)) = found else {
            summary.unknown += 1;
            continue;
        };
        let e = acc.entry(id).or_insert(Acc {
            kind,
            ports: vec![],
            os: None,
            hostname: None,
            vendor: None,
        });
        for p in &h.ports {
            if !e
                .ports
                .iter()
                .any(|q| q.port == p.port && q.proto == p.proto)
            {
                e.ports.push(p.clone());
            }
        }
        if let Some(os) = &h.os {
            if e.os.as_ref().is_none_or(|o| o.accuracy < os.accuracy) {
                e.os = Some(os.clone());
            }
        }
        e.hostname = e.hostname.take().or(h.obs.hostname.clone());
        e.vendor = e.vendor.take().or(h.obs.vendor.clone());
    }

    for (id, mut a) in acc {
        let earlier: Option<String> = tx
            .query_row(
                "SELECT ports FROM devices WHERE id = ?1 AND deep_scanned >= ?2",
                params![id, run_started],
                |r| r.get(0),
            )
            .optional()?;
        let same_run = earlier.is_some();
        if let Some(prev) = earlier.and_then(|p| serde_json::from_str::<Vec<Port>>(&p).ok()) {
            for p in prev {
                if !a
                    .ports
                    .iter()
                    .any(|q| q.port == p.port && q.proto == p.proto)
                {
                    a.ports.push(p);
                }
            }
        }
        a.ports
            .sort_by(|x, y| (x.port, &x.proto).cmp(&(y.port, &y.proto)));
        // History: ports opened or closed since the previous deep scan (first batch of this run
        // touching the device only). A scan that found nothing is not proof the ports closed
        // (host timeout), so closures are only recorded when some port answered.
        if !same_run {
            let before: Vec<Port> = tx
                .query_row(
                    "SELECT ports, deep_scanned FROM devices WHERE id = ?1",
                    [&id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)),
                )
                .optional()?
                .filter(|(_, scanned)| scanned.is_some())
                .and_then(|(p, _)| serde_json::from_str(&p).ok())
                .unwrap_or_default();
            let scanned_before: bool = tx
                .query_row(
                    "SELECT deep_scanned IS NOT NULL FROM devices WHERE id = ?1",
                    [&id],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false);
            let has = |list: &[Port], p: &Port| {
                list.iter().any(|q| q.port == p.port && q.proto == p.proto)
            };
            if scanned_before {
                for p in a.ports.iter().filter(|p| !has(&before, p)) {
                    let svc = p.service.clone().unwrap_or_default();
                    event(
                        &tx,
                        &id,
                        now,
                        "port_opened",
                        &format!(
                            "Port {}/{} ouvert{}",
                            p.port,
                            p.proto,
                            if svc.is_empty() {
                                String::new()
                            } else {
                                format!(" ({svc})")
                            }
                        ),
                        json!({ "port": p.port, "proto": p.proto, "service": p.service }),
                    )?;
                }
                if !a.ports.is_empty() {
                    for p in before.iter().filter(|p| !has(&a.ports, p)) {
                        event(
                            &tx,
                            &id,
                            now,
                            "port_closed",
                            &format!("Port {}/{} fermé", p.port, p.proto),
                            json!({ "port": p.port, "proto": p.proto, "service": p.service }),
                        )?;
                    }
                }
            }
        }
        summary.devices += 1;
        summary.ports += a.ports.len();
        let ports = serde_json::to_string(&a.ports)?;
        if a.kind == "container" {
            // The image is authoritative for a container's OS.
            tx.execute(
                "UPDATE devices SET ports = ?2, deep_scanned = ?3 WHERE id = ?1",
                params![id, ports, now],
            )?;
        } else {
            tx.execute(
                "UPDATE devices SET ports = ?2, deep_scanned = ?3,
                   hostname = COALESCE(hostname, ?4), vendor = COALESCE(vendor, ?5) WHERE id = ?1",
                params![id, ports, now, a.hostname, a.vendor],
            )?;
            if let Some(os) = a.os {
                tx.execute(
                    "UPDATE devices SET os = ?2, os_family = ?3, os_accuracy = ?4 WHERE id = ?1",
                    params![id, os.name, os.family, os.accuracy],
                )?;
            }
        }
    }
    refresh_derived(&tx)?;
    tx.commit()?;
    Ok(summary)
}

/// Totals for a whole deep run (several batches), read back from the database.
pub fn deep_run_summary(
    conn: &rusqlite::Connection,
    run_started: i64,
) -> anyhow::Result<DeepSummary> {
    let (devices, ports): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(json_array_length(ports)), 0) FROM devices WHERE deep_scanned >= ?1",
        [run_started],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(DeepSummary {
        devices: devices as usize,
        ports: ports as usize,
        unknown: 0,
    })
}

// ---------------------------------------------------------------- docker

pub fn ingest_docker(
    conn: &mut rusqlite::Connection,
    r: &DockerResult,
    local: Option<&LocalInfo>,
    now: i64,
) -> anyhow::Result<DockerSummary> {
    let tx = conn.transaction()?;
    let mut summary = DockerSummary::default();
    let host = &r.host;
    let prefix = host.id_prefix();
    let local_daemon = host.is_local();

    // Rule 4: the device running the daemon carries its info. A local daemon is `self`; a
    // remote one is the LAN device at the address of its URL, when the inventory knows it.
    let docker_name = r.info.get("name").and_then(Value::as_str);
    let anchor: Option<String> = if local_daemon {
        upsert_self(
            &tx,
            local.and_then(|l| l.hostname.as_deref()).or(docker_name),
            now,
        )?;
        Some(SELF_ID.into())
    } else {
        docker_anchor(&tx, host)?
    };
    if let Some(a) = &anchor {
        let meta: String =
            tx.query_row("SELECT meta FROM devices WHERE id = ?1", [a], |r| r.get(0))?;
        let mut meta: Value = serde_json::from_str(&meta).unwrap_or_else(|_| json!({}));
        if !meta.is_object() {
            meta = json!({});
        }
        meta["docker"] = r.info.clone();
        tx.execute(
            "UPDATE devices SET meta = ?1 WHERE id = ?2",
            params![meta.to_string(), a],
        )?;
    }
    // Where the published ports of this daemon are reached from the browser.
    let address = host.public_hostname.clone().or_else(|| {
        (!local_daemon)
            .then(|| host.url_host().map(String::from))
            .flatten()
    });
    let host_meta = json!({
        "key": host.key,
        "name": host.name.as_deref().or(docker_name),
        "address": address,
        "anchor": anchor,
    });
    let net_meta = |extra: Value| {
        let mut m = json!({
            "docker_host": host.key,
            "docker_host_name": host.name.as_deref().or(docker_name),
            "anchor": anchor,
        });
        if let (Some(m), Some(e)) = (m.as_object_mut(), extra.as_object()) {
            m.extend(e.clone());
        }
        m
    };

    // Networks
    let host_net = docker_network_id(&format!("{prefix}host"));
    let mut keep_nets: HashSet<String> = HashSet::new();
    for n in r.networks.iter().filter(|n| n.name != "none") {
        let id = docker_network_id(&format!("{prefix}{}", n.name));
        upsert_network(
            &tx,
            &id,
            "docker",
            Some(&n.name),
            n.cidr.as_deref(),
            n.driver.as_deref(),
            n.gateway.as_deref(),
            &net_meta(json!({ "internal": n.internal })),
            now,
        )?;
        keep_nets.insert(id);
    }
    let needs_host = r
        .containers
        .iter()
        .any(|c| c.network_mode.as_deref() == Some("host"));
    if needs_host && !keep_nets.contains(&host_net) {
        upsert_network(
            &tx,
            &host_net,
            "docker",
            Some("host"),
            None,
            Some("host"),
            None,
            &net_meta(json!({})),
            now,
        )?;
        keep_nets.insert(host_net.clone());
    }
    // Only this daemon's networks and containers are pruned; rows written before multi-host
    // support have no `docker_host` and belong to the primary daemon.
    let owned = |col: &str| {
        format!(
            "(json_extract(meta, '{col}') = ?1 OR (?2 AND json_extract(meta, '{col}') IS NULL))"
        )
    };
    {
        let existing: Vec<String> = tx
            .prepare(&format!(
                "SELECT id FROM networks WHERE kind = 'docker' AND {}",
                owned("$.docker_host")
            ))?
            .query_map(params![host.key, host.primary], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for id in existing.iter().filter(|id| !keep_nets.contains(*id)) {
            tx.execute("DELETE FROM networks WHERE id = ?1", [id])?;
        }
    }
    summary.networks = keep_nets.len();

    // Address of host-mode containers: the address of the machine running the daemon.
    let local_ip = if local_daemon {
        local
            .and_then(LocalInfo::primary_ip)
            .map(|ip| ip.to_string())
    } else {
        None
    };
    let host_ip: Option<String> = match (local_ip, &anchor) {
        (Some(ip), _) => Some(ip),
        (None, Some(a)) => tx
            .query_row(
                "SELECT ip FROM interfaces WHERE device_id = ?1 AND ip IS NOT NULL
                 ORDER BY (status = 'online') DESC, id LIMIT 1",
                [a],
                |r| r.get(0),
            )
            .optional()?,
        (None, None) => host
            .url_host()
            .filter(|h| h.parse::<Ipv4Addr>().is_ok())
            .map(String::from),
    };

    // Containers (rules 3, 5, 8)
    let mut keep_ctrs: HashSet<String> = HashSet::new();
    let mut ctr_ips: HashSet<String> = HashSet::new();
    let mut ctr_macs: HashSet<String> = HashSet::new();
    for c in &r.containers {
        let id = format!("ctr:{prefix}{}", c.name);
        let existed = device_exists(&tx, &id)?;
        let prev_status: Option<String> = tx
            .query_row("SELECT status FROM devices WHERE id = ?1", [&id], |r| {
                r.get(0)
            })
            .optional()?;
        match prev_status.as_deref() {
            Some("running") if c.status != "running" => event(
                &tx,
                &id,
                now,
                "stopped",
                &format!("Conteneur arrêté ({})", c.status),
                json!({ "status": c.status }),
            )?,
            Some(p) if p != "running" && c.status == "running" => {
                event(&tx, &id, now, "started", "Conteneur redémarré", json!({}))?
            }
            _ => {}
        }
        let os = match (&c.os, &c.arch) {
            (Some(o), Some(a)) => Some(format!("{o}/{a}")),
            (Some(o), None) => Some(o.clone()),
            _ => None,
        };
        let meta = json!({
            "container_id": c.id,
            "compose_project": c.compose_project,
            "compose_service": c.compose_service,
            "health": c.health,
            "published": c.published,
            "network_mode": c.network_mode,
            "base_image": c.base_image,
            "analysis": c.details,
            "links": c.links,
            "docker_host": host_meta,
            "repo_digests": c.repo_digests,
            "exposed": c.exposed,
            "port_bindings": c.bindings,
        });
        tx.execute(
            "INSERT INTO devices (id, kind, name, image, os, os_family, status, meta, first_seen, last_seen)
             VALUES (?1, 'container', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(id) DO UPDATE SET kind = 'container', role = NULL, category = NULL,
               name = excluded.name, image = excluded.image, os = excluded.os, os_family = excluded.os_family,
               status = excluded.status, meta = excluded.meta, last_seen = excluded.last_seen",
            params![id, c.name, c.image, os, c.os, c.status, meta.to_string(), now],
        )?;
        tx.execute("DELETE FROM interfaces WHERE device_id = ?1", [&id])?;
        let status = if c.status == "running" {
            "online"
        } else {
            "offline"
        };
        if c.network_mode.as_deref() == Some("host") {
            upsert_iface(
                &tx,
                &IfaceIn {
                    device: &id,
                    network: &host_net,
                    ip: host_ip.as_deref(),
                    ipv6: None,
                    mac: None,
                    vendor: None,
                    iface: Some("host"),
                    gateway: None,
                    status,
                },
                now,
            )?;
        } else {
            for n in c.networks.iter().filter(|n| n.network != "none") {
                let net_id = docker_network_id(&format!("{prefix}{}", n.network));
                if !keep_nets.contains(&net_id) {
                    upsert_network(
                        &tx,
                        &net_id,
                        "docker",
                        Some(&n.network),
                        None,
                        None,
                        None,
                        &net_meta(json!({})),
                        now,
                    )?;
                    keep_nets.insert(net_id.clone());
                }
                upsert_iface(
                    &tx,
                    &IfaceIn {
                        device: &id,
                        network: &net_id,
                        ip: n.ip.as_deref(),
                        ipv6: n.ipv6.as_deref(),
                        mac: n.mac.as_deref(),
                        vendor: None,
                        iface: Some(&n.network),
                        gateway: n.gateway.as_deref(),
                        status,
                    },
                    now,
                )?;
                // Rule 6 only for local containers: remote bridge addresses are not on this LAN.
                if local_daemon {
                    ctr_ips.extend(n.ip.clone());
                    ctr_macs.extend(n.mac.clone());
                }
            }
        }
        if c.status == "running" {
            summary.running += 1;
        }
        if !existed {
            summary.new_devices.push(NewDevice {
                id: id.clone(),
                kind: "container".into(),
                name: c.name.clone(),
                ip: c.networks.iter().find_map(|n| n.ip.clone()),
            });
        }
        keep_ctrs.insert(id);
    }
    summary.containers = r.containers.len();
    {
        let existing: Vec<String> = tx
            .prepare(&format!(
                "SELECT id FROM devices WHERE kind = 'container' AND {}",
                owned("$.docker_host.key")
            ))?
            .query_map(params![host.key, host.primary], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for id in existing.iter().filter(|id| !keep_ctrs.contains(*id)) {
            tx.execute("DELETE FROM devices WHERE id = ?1", [id])?;
            summary.removed += 1;
        }
    }

    // Rule 6, other direction: hosts created by nmap for what is really a container.
    {
        let rows: Vec<(i64, Option<String>, Option<String>)> = tx
            .prepare(
                "SELECT i.id, i.ip, i.mac FROM interfaces i JOIN devices d ON d.id = i.device_id
                 WHERE d.kind = 'host' AND d.id != 'self'",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        for (id, ip, mac) in rows {
            let is_ctr = ip.is_some_and(|ip| ctr_ips.contains(&ip))
                || mac.is_some_and(|m| ctr_macs.contains(&m));
            if is_ctr {
                tx.execute("DELETE FROM interfaces WHERE id = ?1", [id])?;
            }
        }
        purge_hostless(&tx)?;
    }
    recompute_host_status(&tx)?;
    refresh_derived(&tx)?;
    tx.commit()?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        scan::{
            ContainerNet, ContainerObs, DeepHost, DockerNetwork, HostObs, LocalIface, OsGuess,
            netinfo, nmap_xml,
        },
        store::{query, schema},
    };
    use rusqlite::Connection;

    const DAY: i64 = 86_400;

    fn db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        schema::configure(&c, false).unwrap();
        schema::migrate(&mut c).unwrap();
        c
    }

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    fn local() -> LocalInfo {
        LocalInfo {
            hostname: Some("pi5".into()),
            ifaces: vec![LocalIface {
                name: "eth0".into(),
                ip: "10.10.20.5".parse().unwrap(),
                prefix: 24,
                mac: Some("dc:a6:32:00:00:05".into()),
            }],
            all_ips: vec!["10.10.20.5".parse().unwrap(), "172.17.0.1".parse().unwrap()],
            gateway: Some("10.10.20.1".parse().unwrap()),
        }
    }

    fn obs(ip: &str, mac: Option<&str>) -> HostObs {
        HostObs {
            ip: ip.parse().unwrap(),
            mac: mac.map(String::from),
            vendor: None,
            hostname: None,
            rtt_us: None,
        }
    }

    fn fast(hosts: Vec<HostObs>) -> FastResult {
        FastResult {
            subnets: vec![net("10.10.20.0/24")],
            hosts,
            local: local(),
            ..Default::default()
        }
    }

    fn dev(c: &Connection, id: &str) -> Option<query::DeviceDto> {
        query::get_device(c, id).unwrap()
    }

    #[test]
    fn proxy_arp_mac_identifies_only_the_gateway() {
        let mut c = db();
        let ext = "aa:bb:cc:00:00:01";
        let mut hosts: Vec<HostObs> = (100..112)
            .map(|i| obs(&format!("10.10.20.{i}"), Some(ext)))
            .collect();
        hosts.push(obs("10.10.20.1", Some(ext)));
        hosts.push(obs("10.10.20.10", Some("00:11:32:aa:bb:10")));
        ingest_fast(&mut c, &fast(hosts), 1000, 30).unwrap();
        // The gateway keeps the MAC identity and is flagged; the proxied IPs are separate devices.
        let gw = dev(&c, &format!("mac:{ext}")).unwrap();
        assert_eq!(gw.role.as_deref(), Some("gateway"));
        assert_eq!(gw.meta["proxy_arp"], 13);
        assert_eq!(gw.category.as_deref(), Some("router"));
        assert_eq!(gw.interfaces.len(), 1);
        assert!(dev(&c, "ip:10.10.20.105").is_some());
        assert!(dev(&c, "mac:00:11:32:aa:bb:10").is_some());
        // Only real identities are recorded as MAC anchors.
        let anchors: i64 = c
            .query_row("SELECT COUNT(*) FROM mac_identities", [], |r| r.get(0))
            .unwrap();
        assert_eq!(anchors, 2);
        // Next scan without the flood: the flag goes away.
        ingest_fast(&mut c, &fast(vec![obs("10.10.20.1", Some(ext))]), 2000, 30).unwrap();
        assert!(
            dev(&c, &format!("mac:{ext}"))
                .unwrap()
                .meta
                .get("proxy_arp")
                .is_none()
        );
    }

    #[test]
    fn history_records_moves_ports_and_reassignments() {
        let mut c = db();
        let kinds = |c: &Connection, id: &str| -> Vec<String> {
            query::list_events(c, id, 50)
                .unwrap()
                .into_iter()
                .rev()
                .map(|e| e.kind)
                .collect()
        };
        let a = "mac:aa:00:00:00:00:0a";
        ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.30", Some("aa:00:00:00:00:0a"))]),
            1000,
            7,
        )
        .unwrap();
        // DHCP gives A another address.
        ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.31", Some("aa:00:00:00:00:0a"))]),
            1100,
            7,
        )
        .unwrap();
        assert_eq!(kinds(&c, a), ["new", "ip_change"]);
        // B takes A's old address while A is away.
        ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.31", Some("aa:00:00:00:00:0b"))]),
            1200,
            7,
        )
        .unwrap();
        assert_eq!(
            kinds(&c, a),
            ["new", "ip_change", "ip_reassigned", "offline"]
        );
        assert_eq!(kinds(&c, "mac:aa:00:00:00:00:0b"), ["ip_reassigned", "new"]);

        let port = |n: u16| Port {
            port: n,
            proto: "tcp".into(),
            service: None,
            product: None,
            version: None,
        };
        let deep = |ports: Vec<Port>| DeepResult {
            hosts: vec![DeepHost {
                obs: obs("10.10.20.31", Some("aa:00:00:00:00:0b")),
                ports,
                os: None,
            }],
        };
        ingest_deep(&mut c, &deep(vec![port(22)]), 1300, 1300).unwrap();
        // First deep scan: no drift event, nothing to compare with.
        assert!(
            !kinds(&c, "mac:aa:00:00:00:00:0b")
                .iter()
                .any(|k| k.starts_with("port_"))
        );
        ingest_deep(&mut c, &deep(vec![port(3389)]), 1400, 1400).unwrap();
        let k = kinds(&c, "mac:aa:00:00:00:00:0b");
        assert!(k.contains(&"port_opened".to_string()) && k.contains(&"port_closed".to_string()));
        // An empty answer is not proof the ports closed.
        ingest_deep(&mut c, &deep(vec![]), 1500, 1500).unwrap();
        assert_eq!(
            kinds(&c, "mac:aa:00:00:00:00:0b")
                .iter()
                .filter(|k| *k == "port_closed")
                .count(),
            1
        );
    }

    #[test]
    fn notes_approval_and_ssh_export() {
        let mut c = db();
        let mut fr = fast(vec![obs("10.10.20.40", Some("aa:00:00:00:00:40"))]);
        fr.hosts[0].hostname = Some("pve.home.lan".into());
        // A first device is the baseline; the second one, found later, waits for review.
        ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.9", Some("aa:00:00:00:00:09"))]),
            900,
            7,
        )
        .unwrap();
        assert!(dev(&c, "mac:aa:00:00:00:00:09").unwrap().notes.approved);
        fr.hosts.push(obs("10.10.20.9", Some("aa:00:00:00:00:09")));
        ingest_fast(&mut c, &fr, 1000, 7).unwrap();
        let id = "mac:aa:00:00:00:00:40";
        assert!(
            !dev(&c, id).unwrap().notes.approved,
            "a new device waits for review"
        );
        let a = query::Annotations {
            notes: "Baie 2 port 14".into(),
            tags: vec![" prod ".into(), "prod".into(), "hyperviseur".into()],
            owner: "Awa".into(),
            critical: true,
            approved: true,
        };
        query::save_annotations(&c, id, &a, 1001).unwrap();
        let n = dev(&c, id).unwrap().notes;
        assert_eq!(n.tags, ["hyperviseur", "prod"]);
        assert!(n.critical && n.approved);
        c.execute("UPDATE devices SET os_family = 'Linux' WHERE id = ?1", [id])
            .unwrap();
        let cfg = query::ssh_config(&query::load_devices(&c).unwrap(), Some("root"));
        assert!(
            cfg.contains("Host pve\n  HostName 10.10.20.40\n  User root"),
            "{cfg}"
        );
        assert!(cfg.contains("Awa"));
        assert_eq!(query::approve_all(&c, 1002).unwrap(), 0);
    }

    #[test]
    fn omada_view_is_stored_and_classifies_equipment() {
        let mut c = db();
        let l2 = |mac: &str, role: &str| crate::scan::omada::L2Info {
            mac: mac.into(),
            ip: None,
            name: None,
            role: role.into(),
            model: None,
            uplink_mac: Some("aa:00:00:00:00:01".into()),
            uplink_name: None,
            uplink_port: Some("3".into()),
            ssid: None,
            wireless: false,
            signal: None,
            rssi: None,
            vlan: None,
            clients: None,
            online: true,
            site: "Maison".into(),
            detail: Default::default(),
        };
        let mut fr = fast(vec![
            obs("10.10.20.2", Some("aa:00:00:00:00:02")),
            obs("10.10.20.30", Some("aa:00:00:00:00:30")),
        ]);
        fr.l2 = vec![
            l2("aa:00:00:00:00:02", "switch"),
            l2("aa:00:00:00:00:30", "client"),
        ];
        fr.l2_ok = true;
        ingest_fast(&mut c, &fr, 1000, 7).unwrap();
        let sw = dev(&c, "mac:aa:00:00:00:00:02").unwrap();
        assert_eq!(sw.category.as_deref(), Some("switch"));
        assert_eq!(sw.meta["l2"]["uplink_port"], "3");
        let client = dev(&c, "mac:aa:00:00:00:00:30").unwrap();
        assert_eq!(client.meta["l2"]["role"], "client");

        // The controller answers without the client any more: its view is cleared.
        fr.l2.pop();
        ingest_fast(&mut c, &fr, 1001, 7).unwrap();
        assert!(
            dev(&c, "mac:aa:00:00:00:00:30")
                .unwrap()
                .meta
                .get("l2")
                .is_none()
        );
        // Controller down: nothing is touched.
        fr.l2_ok = false;
        fr.l2.clear();
        ingest_fast(&mut c, &fr, 1002, 7).unwrap();
        assert_eq!(
            dev(&c, "mac:aa:00:00:00:00:02").unwrap().meta["l2"]["role"],
            "switch"
        );
    }

    #[test]
    fn last_connection_of_a_gone_device_is_kept_as_old() {
        let mut c = db();
        let l2 = |mac: &str,
                  role: &str,
                  online: bool,
                  uplink_mac: Option<&str>,
                  uplink_port: Option<&str>,
                  signal: Option<i64>| crate::scan::omada::L2Info {
            mac: mac.into(),
            ip: None,
            name: None,
            role: role.into(),
            model: None,
            uplink_mac: uplink_mac.map(String::from),
            uplink_name: None,
            uplink_port: uplink_port.map(String::from),
            ssid: None,
            wireless: false,
            signal,
            rssi: None,
            vlan: None,
            clients: None,
            online,
            site: "Maison".into(),
            detail: Default::default(),
        };
        let sw_mac = "aa:00:00:00:00:01";
        let pc_mac = "aa:00:00:00:00:30";
        let pc_id = format!("mac:{pc_mac}");
        let sw_l2 = |online: bool, uplink: Option<&str>| {
            l2(sw_mac, "switch", online, uplink, Some("5"), None)
        };

        // (1) Switch and client listed by the controller.
        let mut fr = fast(vec![
            obs("10.10.20.2", Some(sw_mac)),
            obs("10.10.20.30", Some(pc_mac)),
        ]);
        fr.l2 = vec![
            sw_l2(true, Some("aa:00:00:00:00:aa")),
            l2(pc_mac, "client", true, Some(sw_mac), Some("3"), Some(70)),
        ];
        fr.l2_ok = true;
        ingest_fast(&mut c, &fr, 1000, 7).unwrap();

        // (2) The client is gone from both the hosts and the controller: its link is kept, old.
        fr.hosts = vec![obs("10.10.20.2", Some(sw_mac))];
        fr.l2 = vec![sw_l2(true, Some("aa:00:00:00:00:aa"))];
        ingest_fast(&mut c, &fr, 1010, 7).unwrap();
        let pc = dev(&c, &pc_id).unwrap();
        let kept = &pc.meta["l2"];
        assert_eq!(kept["stale"], true);
        assert_eq!(kept["online"], false);
        assert_eq!(kept["uplink_port"], "3");
        assert!(kept.get("signal").is_none());

        // (3) An identical scan leaves it unchanged.
        ingest_fast(&mut c, &fr, 1020, 7).unwrap();
        assert_eq!(dev(&c, &pc_id).unwrap().meta.get("l2"), Some(kept));

        // (4) The client answers again without being listed: the link is cleared.
        fr.hosts.push(obs("10.10.20.30", Some(pc_mac)));
        ingest_fast(&mut c, &fr, 1030, 7).unwrap();
        assert!(dev(&c, &pc_id).unwrap().meta.get("l2").is_none());

        // (5) Listed again: the new link is current, not old.
        fr.l2.push(l2(
            pc_mac,
            "client",
            true,
            Some(sw_mac),
            Some("3"),
            Some(70),
        ));
        ingest_fast(&mut c, &fr, 1040, 7).unwrap();
        assert!(dev(&c, &pc_id).unwrap().meta["l2"].get("stale").is_none());

        // (6) A silent switch listed without its uplink keeps the old one, marked old.
        fr.hosts = vec![obs("10.10.20.30", Some(pc_mac))];
        fr.l2 = vec![l2(sw_mac, "switch", false, None, None, None)];
        ingest_fast(&mut c, &fr, 1050, 7).unwrap();
        let sw = dev(&c, &format!("mac:{sw_mac}")).unwrap();
        assert_eq!(sw.meta["l2"]["uplink_mac"], "aa:00:00:00:00:aa");
        assert_eq!(sw.meta["l2"]["uplink_port"], "5");
        assert_eq!(sw.meta["l2"]["stale"], true);
    }

    #[test]
    fn throughput_comes_from_two_readings_and_old_details_are_kept() {
        use crate::scan::omada::{L2Info, parse_client, parse_devices, parse_switch_ports};
        let mut c = db();
        let (sw_mac, pc_mac) = ("aa:00:00:00:00:01", "aa:00:00:00:00:30");
        let client = |at: i64, bytes: i64, uptime: i64| -> L2Info {
            let v = json!({"mac": pc_mac, "switchMac": sw_mac, "port": 3, "trafficDown": bytes, "trafficUp": 0, "uptime": uptime});
            let mut e = parse_client(&v, "Maison").unwrap();
            e.detail.read_at = Some(at);
            e
        };
        // `None`: the switch is listed, but its ports could not be read.
        let switch = |read: Option<(i64, i64)>| -> L2Info {
            let list = json!([{"type": "switch", "mac": sw_mac, "statusCategory": 1, "uptimeLong": 9_999_999}]);
            let mut e = parse_devices(&list, "Maison").remove(0);
            if let Some((at, tx)) = read {
                e.detail.ports = parse_switch_ports(
                    &json!({"ports": [{"port": 3, "portStatus": {"linkStatus": 1, "tx": tx}}]}),
                );
                e.detail.read_at = Some(at);
            }
            e
        };
        let mut scan = |at: i64, l2: Vec<L2Info>| {
            let mut fr = fast(vec![
                obs("10.10.20.2", Some(sw_mac)),
                obs("10.10.20.30", Some(pc_mac)),
            ]);
            fr.l2 = l2;
            fr.l2_ok = true;
            ingest_fast(&mut c, &fr, at, 7).unwrap();
            let l2 = |mac: &str| dev(&c, &format!("mac:{mac}")).unwrap().meta["l2"].clone();
            (l2(pc_mac), l2(sw_mac))
        };

        let (pc, sw) = scan(
            1000,
            vec![client(1000, 1000, 5000), switch(Some((1000, 1000)))],
        );
        assert!(pc.get("down").is_none() && sw["ports"][0].get("down").is_none());
        // 7500 bytes in 60 s: 1000 bit/s.
        let (pc, sw) = scan(
            1060,
            vec![client(1060, 8500, 5060), switch(Some((1060, 8500)))],
        );
        assert_eq!((&pc["down"], &pc["up"]), (&json!(1000), &json!(0)));
        assert_eq!(sw["ports"][0]["down"], 1000);
        // Unread ports are kept, still dated from their own reading.
        let (pc, sw) = scan(1120, vec![client(1120, 100, 5120), switch(None)]);
        assert_eq!(
            (&sw["read_at"], &sw["ports"][0]["down"]),
            (&json!(1060), &json!(1000))
        );
        // The counter went back, then the client reconnected: no throughput.
        assert!(pc.get("down").is_none());
        let (pc, _) = scan(1180, vec![client(1180, 900, 10), switch(None)]);
        assert!(pc.get("down").is_none());
        // Too far apart to mean anything.
        let (pc, _) = scan(9000, vec![client(9000, 99_900, 9000), switch(None)]);
        assert!(pc.get("down").is_none());
    }

    fn count(c: &Connection, sql: &str) -> i64 {
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn real_fixtures_end_to_end() {
        let mut c = db();
        let nd = netinfo::analyze(
            include_str!("../../tests/fixtures/ip_addr.json"),
            include_str!("../../tests/fixtures/ip_route_default.json"),
            &["lo".into(), "docker".into(), "br-".into(), "veth".into()],
            22,
        )
        .unwrap();
        let sn = nmap_xml::parse(include_str!("../../tests/fixtures/nmap_sn_lan.xml")).unwrap();
        let fr = FastResult {
            subnets: vec![net("10.10.20.0/24"), net("192.0.2.0/24")],
            hosts: sn.up_hosts().filter_map(|h| h.to_obs()).collect(),
            local: nd.local.clone(),
            ..Default::default()
        };
        let s = ingest_fast(&mut c, &fr, 1000, 7).unwrap();
        // 7 alive, 2 of which are the scanner itself.
        assert_eq!(s.new_devices.len(), 5);
        assert!(dev(&c, "ip:192.0.2.2").is_none() && dev(&c, "ip:10.10.20.2").is_none());
        let me = dev(&c, "self").unwrap();
        assert_eq!(me.interfaces.len(), 2);
        let gw = dev(&c, "mac:02:fc:00:00:00:05").unwrap();
        assert_eq!(gw.role.as_deref(), Some("gateway"));
        assert_eq!(gw.category.as_deref(), Some("router"));
        assert_eq!(
            dev(&c, "mac:24:0a:c4:01:02:03")
                .unwrap()
                .category
                .as_deref(),
            Some("iot")
        );
        assert_eq!(
            dev(&c, "mac:b8:27:eb:12:34:56")
                .unwrap()
                .category
                .as_deref(),
            Some("server")
        );

        let deep =
            nmap_xml::parse(include_str!("../../tests/fixtures/nmap_deep_root.xml")).unwrap();
        let dr = DeepResult {
            hosts: deep.up_hosts().filter_map(|h| h.to_deep()).collect(),
        };
        let ds = ingest_deep(&mut c, &dr, 1100, 1100).unwrap();
        assert_eq!((ds.devices, ds.ports, ds.unknown), (4, 9, 0));
        let nas = dev(&c, "mac:00:11:32:aa:bb:01").unwrap();
        assert_eq!(nas.category.as_deref(), Some("nas"));
        assert_eq!(nas.os.as_deref(), Some("Linux 5.3 - 5.4"));
        assert_eq!(nas.os_accuracy, Some(97));
        assert_eq!(nas.deep_scanned, Some(1100));
        assert_eq!(nas.ports.as_array().unwrap().len(), 3);
        assert_eq!(
            dev(&c, "mac:00:1b:a9:77:88:99")
                .unwrap()
                .category
                .as_deref(),
            Some("printer")
        );
    }

    #[test]
    fn mac_device_absorbs_ip_device() {
        let mut c = db();
        // Non-root discovery: no MAC.
        ingest_fast(&mut c, &fast(vec![obs("10.10.20.10", None)]), 1000, 7).unwrap();
        assert!(dev(&c, "ip:10.10.20.10").is_some());
        let dr = DeepResult {
            hosts: vec![DeepHost {
                obs: obs("10.10.20.10", None),
                ports: vec![Port {
                    port: 22,
                    proto: "tcp".into(),
                    service: Some("ssh".into()),
                    product: None,
                    version: None,
                }],
                os: Some(OsGuess {
                    name: "Linux 6.1".into(),
                    family: Some("Linux".into()),
                    accuracy: Some(95),
                }),
            }],
        };
        ingest_deep(&mut c, &dr, 1100, 1100).unwrap();
        // Root discovery now reports the MAC.
        let s = ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.10", Some("aa:bb:cc:00:00:10"))]),
            2000,
            7,
        )
        .unwrap();
        assert!(s.new_devices.is_empty(), "a merge is not a new device");
        assert!(dev(&c, "ip:10.10.20.10").is_none());
        let d = dev(&c, "mac:aa:bb:cc:00:00:10").unwrap();
        assert_eq!(d.os.as_deref(), Some("Linux 6.1"));
        assert_eq!(d.ports.as_array().unwrap().len(), 1);
        assert_eq!(d.first_seen, 1000);
        assert_eq!(d.interfaces.len(), 1);
        assert_eq!(d.interfaces[0].mac.as_deref(), Some("aa:bb:cc:00:00:10"));
    }

    #[test]
    fn macless_sighting_keeps_known_device() {
        let mut c = db();
        ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.10", Some("aa:bb:cc:00:00:10"))]),
            1000,
            7,
        )
        .unwrap();
        ingest_fast(&mut c, &fast(vec![obs("10.10.20.10", None)]), 1300, 7).unwrap();
        assert!(dev(&c, "ip:10.10.20.10").is_none());
        assert_eq!(
            count(&c, "SELECT COUNT(*) FROM devices WHERE kind = 'host'"),
            2
        ); // + self
        assert_eq!(dev(&c, "mac:aa:bb:cc:00:00:10").unwrap().status, "online");
    }

    #[test]
    fn dhcp_lease_change_replaces_interface() {
        let mut c = db();
        ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.50", Some("aa:bb:cc:00:00:50"))]),
            1000,
            7,
        )
        .unwrap();
        ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.51", Some("aa:bb:cc:00:00:50"))]),
            1300,
            7,
        )
        .unwrap();
        let d = dev(&c, "mac:aa:bb:cc:00:00:50").unwrap();
        assert_eq!(d.interfaces.len(), 1);
        assert_eq!(d.interfaces[0].ip.as_deref(), Some("10.10.20.51"));
        assert_eq!(d.name.as_deref(), Some("10.10.20.51"));
    }

    #[test]
    fn offline_then_back_then_purged() {
        let mut c = db();
        let a = obs("10.10.20.20", Some("aa:bb:cc:00:00:20"));
        let b = obs("10.10.20.21", Some("aa:bb:cc:00:00:21"));
        ingest_fast(&mut c, &fast(vec![a.clone(), b.clone()]), 1000, 7).unwrap();
        let s = ingest_fast(&mut c, &fast(vec![a.clone()]), 1300, 7).unwrap();
        assert_eq!(s.went_offline, 1);
        let d = dev(&c, "mac:aa:bb:cc:00:00:21").unwrap();
        assert_eq!(d.status, "offline");
        assert_eq!(d.interfaces[0].status, "offline");
        assert_eq!(
            d.interfaces[0].last_seen, 1000,
            "last_seen keeps the last sighting"
        );
        let s = ingest_fast(&mut c, &fast(vec![a.clone(), b]), 1600, 7).unwrap();
        assert_eq!((s.came_online, s.went_offline), (1, 0));
        // Gone for longer than STALE_DAYS.
        let s = ingest_fast(&mut c, &fast(vec![a.clone()]), 1700, 7).unwrap();
        assert_eq!(s.purged, 0);
        let s = ingest_fast(&mut c, &fast(vec![a]), 1600 + 8 * DAY, 7).unwrap();
        assert_eq!(s.purged, 1);
        assert!(dev(&c, "mac:aa:bb:cc:00:00:21").is_none());
    }

    #[test]
    fn self_is_never_a_regular_host() {
        let mut c = db();
        let s = ingest_fast(
            &mut c,
            &fast(vec![
                obs("10.10.20.5", None),
                obs("10.10.20.1", Some("00:0d:b9:00:00:01")),
            ]),
            1000,
            7,
        )
        .unwrap();
        assert_eq!(s.new_devices.len(), 1);
        let me = dev(&c, "self").unwrap();
        assert_eq!(me.role.as_deref(), Some("self"));
        assert_eq!(me.name.as_deref(), Some("pi5"));
        assert_eq!(me.interfaces[0].iface.as_deref(), Some("eth0"));
        let gw = dev(&c, "mac:00:0d:b9:00:00:01").unwrap();
        assert_eq!(gw.role.as_deref(), Some("gateway"));
        let n = query::load_networks(&c).unwrap();
        assert_eq!(n[0].gateway.as_deref(), Some("10.10.20.1"));
        assert_eq!(n[0].name.as_deref(), Some("eth0"));
    }

    #[test]
    fn removed_subnet_drops_its_hosts() {
        let mut c = db();
        let mut fr = fast(vec![
            obs("10.10.20.20", Some("aa:bb:cc:00:00:20")),
            obs("10.10.40.7", None),
        ]);
        fr.subnets.push(net("10.10.40.0/24"));
        ingest_fast(&mut c, &fr, 1000, 7).unwrap();
        assert!(dev(&c, "ip:10.10.40.7").is_some());
        ingest_fast(
            &mut c,
            &fast(vec![obs("10.10.20.20", Some("aa:bb:cc:00:00:20"))]),
            1300,
            7,
        )
        .unwrap();
        assert!(dev(&c, "ip:10.10.40.7").is_none());
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM networks WHERE id = 'subnet:10.10.40.0/24'"
            ),
            0
        );
    }

    fn container(name: &str, id: &str, nets: &[(&str, &str, &str)]) -> ContainerObs {
        ContainerObs {
            name: name.into(),
            id: id.into(),
            image: format!("{name}:latest"),
            status: "running".into(),
            health: None,
            network_mode: None,
            networks: nets
                .iter()
                .map(|(n, ip, mac)| ContainerNet {
                    network: n.to_string(),
                    ip: Some(ip.to_string()),
                    ipv6: None,
                    mac: Some(mac.to_string()),
                    gateway: None,
                    aliases: vec![],
                })
                .collect(),
            os: Some("linux".into()),
            arch: Some("arm64".into()),
            base_image: None,
            compose_project: Some("homelab".into()),
            compose_service: Some(name.into()),
            links: Default::default(),
            repo_digests: vec![],
            exposed: vec![],
            bindings: vec![],
            published: vec![],
            details: serde_json::Value::Null,
        }
    }

    fn dnet(name: &str, cidr: &str) -> DockerNetwork {
        DockerNetwork {
            name: name.into(),
            driver: Some("bridge".into()),
            cidr: Some(cidr.into()),
            gateway: None,
            internal: false,
        }
    }

    fn docker_result(containers: Vec<ContainerObs>) -> DockerResult {
        DockerResult {
            host: Default::default(),
            info: json!({ "name": "pi5", "server_version": "29.1" }),
            networks: vec![
                dnet("bridge", "172.17.0.0/16"),
                dnet("proxy", "172.20.0.0/16"),
                dnet("monitoring", "172.21.0.0/16"),
                dnet("none", ""),
            ],
            containers,
        }
    }

    #[test]
    fn each_docker_host_prunes_only_its_own_containers() {
        let mut c = db();
        let primary = docker_result(vec![container(
            "grafana",
            "a1",
            &[("bridge", "172.17.0.3", "02:42:ac:11:00:03")],
        )]);
        ingest_docker(&mut c, &primary, None, 100).unwrap();
        let mut remote = docker_result(vec![container(
            "grafana",
            "b1",
            &[("bridge", "172.17.0.3", "02:42:ac:11:00:03")],
        )]);
        remote.host = crate::config::DockerHost {
            key: "h2".into(),
            url: "tcp://192.0.2.50:2375".into(),
            name: Some("vps".into()),
            public_hostname: None,
            primary: false,
        };
        ingest_docker(&mut c, &remote, None, 110).unwrap();
        let ids = |c: &Connection| -> Vec<String> {
            c.prepare("SELECT id FROM devices WHERE kind = 'container' ORDER BY id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        // Same name on two daemons: two containers, two bridge networks.
        assert_eq!(ids(&c), ["ctr:grafana", "ctr:h2/grafana"]);
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM networks WHERE id IN ('docker:bridge', 'docker:h2/bridge')"
            ),
            2
        );
        // The remote daemon now runs nothing: only its own rows go.
        remote.containers.clear();
        remote.networks.clear();
        ingest_docker(&mut c, &remote, None, 120).unwrap();
        assert_eq!(ids(&c), ["ctr:grafana"]);
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM networks WHERE id LIKE 'docker:h2/%'"
            ),
            0
        );
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM networks WHERE id = 'docker:bridge'"
            ),
            1
        );
        // And the primary daemon does not touch the remote rows either.
        remote.containers = vec![container("redis", "b2", &[])];
        ingest_docker(&mut c, &remote, None, 130).unwrap();
        ingest_docker(&mut c, &primary, None, 140).unwrap();
        assert_eq!(ids(&c), ["ctr:grafana", "ctr:h2/redis"]);
    }

    #[test]
    fn container_on_three_networks_has_three_interfaces() {
        let mut c = db();
        let r = docker_result(vec![container(
            "grafana",
            "abc",
            &[
                ("bridge", "172.17.0.3", "02:42:ac:11:00:03"),
                ("proxy", "172.20.0.3", "02:42:ac:14:00:03"),
                ("monitoring", "172.21.0.3", "02:42:ac:15:00:03"),
            ],
        )]);
        let s = ingest_docker(&mut c, &r, Some(&local()), 1000).unwrap();
        assert_eq!(
            (s.containers, s.running, s.networks, s.new_devices.len()),
            (1, 1, 3, 1)
        );
        let g = dev(&c, "ctr:grafana").unwrap();
        assert_eq!(g.interfaces.len(), 3);
        let macs: HashSet<_> = g.interfaces.iter().filter_map(|i| i.mac.clone()).collect();
        assert_eq!(macs.len(), 3);
        assert_eq!(g.os.as_deref(), Some("linux/arm64"));
        assert_eq!(g.meta["compose_project"], "homelab");
        let me = dev(&c, "self").unwrap();
        assert_eq!(me.meta["docker"]["server_version"], "29.1");
        assert_eq!(
            count(&c, "SELECT COUNT(*) FROM networks WHERE id = 'docker:none'"),
            0
        );
    }

    #[test]
    fn recreated_container_keeps_history_and_removed_ones_go() {
        let mut c = db();
        let a = container(
            "caddy",
            "id1",
            &[("proxy", "172.20.0.2", "02:42:ac:14:00:02")],
        );
        let b = container(
            "adguard",
            "id2",
            &[("bridge", "172.17.0.2", "02:42:ac:11:00:02")],
        );
        ingest_docker(&mut c, &docker_result(vec![a, b]), None, 1000).unwrap();
        // compose down/up: new Docker ID and IP, same name; adguard removed.
        let a2 = container(
            "caddy",
            "id9",
            &[("proxy", "172.20.0.9", "02:42:ac:14:00:09")],
        );
        let s = ingest_docker(&mut c, &docker_result(vec![a2]), None, 2000).unwrap();
        assert_eq!((s.removed, s.new_devices.len()), (1, 0));
        let d = dev(&c, "ctr:caddy").unwrap();
        assert_eq!(d.first_seen, 1000);
        assert_eq!(d.meta["container_id"], "id9");
        assert_eq!(d.interfaces.len(), 1);
        assert_eq!(d.interfaces[0].ip.as_deref(), Some("172.20.0.9"));
        assert!(dev(&c, "ctr:adguard").is_none());
    }

    #[test]
    fn stopped_and_host_mode_containers() {
        let mut c = db();
        ingest_fast(&mut c, &fast(vec![]), 900, 7).unwrap();
        let mut stopped = container("portainer", "p", &[("bridge", "", "")]);
        stopped.status = "exited".into();
        stopped.networks[0].ip = None;
        stopped.networks[0].mac = None;
        let mut hostmode = container("homeassistant", "h", &[]);
        hostmode.network_mode = Some("host".into());
        ingest_docker(&mut c, &docker_result(vec![stopped, hostmode]), None, 1000).unwrap();
        let p = dev(&c, "ctr:portainer").unwrap();
        assert_eq!(p.status, "exited");
        assert_eq!(p.interfaces[0].status, "offline");
        assert_eq!(p.interfaces[0].network_id, "docker:bridge");
        let h = dev(&c, "ctr:homeassistant").unwrap();
        assert_eq!(h.interfaces[0].network_id, "docker:host");
        assert_eq!(h.interfaces[0].ip.as_deref(), Some("10.10.20.5"));
    }

    #[test]
    fn container_addresses_are_not_hosts() {
        let mut c = db();
        let mut fr = fast(vec![obs("172.20.0.3", Some("02:42:ac:14:00:03"))]);
        fr.subnets.push(net("172.20.0.0/24"));
        // nmap ran first and saw the container as a host...
        ingest_fast(&mut c, &fr, 1000, 7).unwrap();
        assert!(dev(&c, "mac:02:42:ac:14:00:03").is_some());
        // ...the Docker scan wins and removes it...
        ingest_docker(
            &mut c,
            &docker_result(vec![container(
                "grafana",
                "g",
                &[("proxy", "172.20.0.3", "02:42:ac:14:00:03")],
            )]),
            None,
            1100,
        )
        .unwrap();
        assert!(dev(&c, "mac:02:42:ac:14:00:03").is_none());
        // ...and later fast scans ignore it.
        let s = ingest_fast(&mut c, &fr, 1200, 7).unwrap();
        assert!(s.new_devices.is_empty());
        assert!(dev(&c, "mac:02:42:ac:14:00:03").is_none());
        assert_eq!(
            count(&c, "SELECT COUNT(*) FROM devices WHERE kind = 'host'"),
            1
        ); // self only
    }

    #[test]
    fn deep_on_container_keeps_image_os() {
        let mut c = db();
        ingest_docker(
            &mut c,
            &docker_result(vec![container(
                "caddy",
                "c",
                &[("proxy", "172.20.0.2", "02:42:ac:14:00:02")],
            )]),
            None,
            1000,
        )
        .unwrap();
        let dr = DeepResult {
            hosts: vec![DeepHost {
                obs: obs("172.20.0.2", None),
                ports: vec![Port {
                    port: 443,
                    proto: "tcp".into(),
                    service: Some("https".into()),
                    product: None,
                    version: None,
                }],
                os: Some(OsGuess {
                    name: "Linux 5.x".into(),
                    family: Some("Linux".into()),
                    accuracy: Some(90),
                }),
            }],
        };
        let s = ingest_deep(&mut c, &dr, 1100, 1100).unwrap();
        assert_eq!(s.ports, 1);
        let d = dev(&c, "ctr:caddy").unwrap();
        assert_eq!(d.os.as_deref(), Some("linux/arm64"));
        assert_eq!(d.ports.as_array().unwrap().len(), 1);
        // Another IP of the same container in a later batch of the same run: merged.
        let dr2 = DeepResult {
            hosts: vec![DeepHost {
                obs: obs("172.20.0.2", None),
                ports: vec![Port {
                    port: 80,
                    proto: "tcp".into(),
                    service: Some("http".into()),
                    product: None,
                    version: None,
                }],
                os: None,
            }],
        };
        ingest_deep(&mut c, &dr2, 1105, 1100).unwrap();
        assert_eq!(
            dev(&c, "ctr:caddy")
                .unwrap()
                .ports
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(deep_run_summary(&c, 1100).unwrap().ports, 2);
        // A new run starts from scratch.
        ingest_deep(&mut c, &dr2, 5000, 5000).unwrap();
        assert_eq!(
            dev(&c, "ctr:caddy")
                .unwrap()
                .ports
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // A host unknown to the inventory is not created by a deep scan.
        let s = ingest_deep(
            &mut c,
            &DeepResult {
                hosts: vec![DeepHost {
                    obs: obs("10.9.9.9", None),
                    ports: vec![],
                    os: None,
                }],
            },
            1200,
            1200,
        )
        .unwrap();
        assert_eq!(s.unknown, 1);
    }
}
