//! Alert engine. Each rule turns the current state (devices, history, observations, policies)
//! into a set of live conditions; the engine opens an alert for a new condition, refreshes a
//! live one, and resolves alerts whose condition is gone. No condition, no alert: alerts are
//! never raised from a single noisy sample and close themselves.
//!
//! Alerts show in the journal, the alert centre and the browser; `crate::notify` can also send
//! them to ntfy, Gotify or a webhook when the user sets one up.

use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ingest::event, query};
use crate::scan::arp::PROXY_ARP_THRESHOLD;

/// A critical machine must stay unreachable this long before it raises an alert.
pub const CRITICAL_DOWN_AFTER: i64 = 120;
/// Days a resolved alert is kept.
pub const ALERT_RETENTION_DAYS: i64 = 90;
/// A port closed on a critical machine is reported for this long if it does not come back.
const SERVICE_DOWN_WINDOW: i64 = 7 * 86_400;
/// A gateway MAC replacement stays visible this long.
const GATEWAY_CHANGE_WINDOW: i64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "critical" => Severity::Critical,
            "warning" => Severity::Warning,
            _ => Severity::Info,
        }
    }
}

/// Ports whose appearance after the baseline is a configuration drift worth an alert.
pub const RISKY_PORTS: &[(u16, &str, Severity)] = &[
    (21, "FTP", Severity::Warning),
    (23, "Telnet", Severity::Critical),
    (135, "RPC Windows", Severity::Warning),
    (139, "NetBIOS", Severity::Warning),
    (445, "SMB", Severity::Warning),
    (1433, "SQL Server", Severity::Warning),
    (1521, "Oracle", Severity::Warning),
    (2375, "API Docker sans TLS", Severity::Critical),
    (3306, "MySQL / MariaDB", Severity::Warning),
    (3389, "Bureau à distance (RDP)", Severity::Warning),
    (5432, "PostgreSQL", Severity::Warning),
    (5900, "VNC", Severity::Warning),
    (6379, "Redis", Severity::Warning),
    (9200, "Elasticsearch", Severity::Warning),
    (11211, "Memcached", Severity::Warning),
    (27017, "MongoDB", Severity::Warning),
];

/// Alert kinds about security (the others are about availability).
pub const SECURITY_KINDS: &[&str] = &[
    "gateway_spoof",
    "gateway_mac_changed",
    "ip_conflict",
    "risky_port",
    "new_on_critical",
];

/// One live condition produced by a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub key: String,
    pub kind: &'static str,
    pub severity: Severity,
    pub device_id: Option<String>,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AlertDto {
    pub id: i64,
    pub key: String,
    pub kind: String,
    pub severity: Severity,
    pub device_id: Option<String>,
    pub title: String,
    pub detail: String,
    pub first_ts: i64,
    pub last_ts: i64,
    /// open | acked | resolved
    pub status: String,
    pub acked_ts: Option<i64>,
    pub resolved_ts: Option<i64>,
}

const ALERT_COLS: &str = "id, key, kind, severity, device_id, title, detail, first_ts, last_ts, status, acked_ts, resolved_ts";

fn alert_row(r: &Row) -> rusqlite::Result<AlertDto> {
    Ok(AlertDto {
        id: r.get(0)?,
        key: r.get(1)?,
        kind: r.get(2)?,
        severity: Severity::parse(&r.get::<_, String>(3)?),
        device_id: r.get(4)?,
        title: r.get(5)?,
        detail: r.get(6)?,
        first_ts: r.get(7)?,
        last_ts: r.get(8)?,
        status: r.get(9)?,
        acked_ts: r.get(10)?,
        resolved_ts: r.get(11)?,
    })
}

fn name_of(tx: &Connection, id: &str) -> rusqlite::Result<String> {
    tx.query_row(
        "SELECT COALESCE(name, hostname, id) FROM devices WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
    .optional()
    .map(|o| o.unwrap_or_else(|| id.to_string()))
}

fn ago(secs: i64) -> String {
    match secs {
        s if s < 120 => format!("{s} s"),
        s if s < 7200 => format!("{} min", s / 60),
        s if s < 2 * 86_400 => format!("{} h", s / 3600),
        s => format!("{} jours", s / 86_400),
    }
}

// ---------------------------------------------------------------- rules

/// A machine marked critical has been unreachable (host offline, container not running) for
/// more than [`CRITICAL_DOWN_AFTER`].
fn rule_critical_down(tx: &Transaction, now: i64) -> rusqlite::Result<Vec<Condition>> {
    let rows: Vec<(String, String, i64)> = tx
        .prepare(
            "SELECT d.id, d.status,
               COALESCE((SELECT MAX(e.ts) FROM device_events e
                         WHERE e.device_id = d.id AND e.kind IN ('offline', 'stopped')), d.last_seen)
             FROM devices d JOIN annotations a ON a.device_id = d.id
             WHERE a.critical = 1 AND d.id != 'self' AND d.status NOT IN ('online', 'running')",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for (id, status, since) in rows {
        let down = now - since;
        if down < CRITICAL_DOWN_AFTER {
            continue;
        }
        let name = name_of(tx, &id)?;
        out.push(Condition {
            key: format!("critical_down:{id}"),
            kind: "critical_down",
            severity: Severity::Critical,
            device_id: Some(id),
            title: format!("{name} ne répond plus"),
            detail: format!(
                "Machine critique injoignable depuis {} (état : {status}).",
                ago(down)
            ),
        });
    }
    Ok(out)
}

/// A device not validated yet was seen within `window` on a network marked critical. Seen, not
/// online: a device that drops off for one scan must not close and reopen its alert.
fn rule_new_on_critical(
    tx: &Transaction,
    now: i64,
    window: i64,
) -> rusqlite::Result<Vec<Condition>> {
    let rows: Vec<(String, String, Option<String>, Option<String>)> = tx
        .prepare(
            "SELECT DISTINCT d.id, n.id, n.cidr, i.ip FROM devices d
               JOIN interfaces i ON i.device_id = d.id AND i.last_seen >= ?1
               JOIN networks n ON n.id = i.network_id
               JOIN network_policies p ON p.network_id = n.id AND p.critical = 1
               LEFT JOIN annotations a ON a.device_id = d.id
             WHERE d.id != 'self' AND d.kind = 'host' AND COALESCE(a.approved, 0) = 0",
        )?
        .query_map([now - window], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for (id, net, cidr, ip) in rows {
        let name = name_of(tx, &id)?;
        out.push(Condition {
            key: format!("new_on_critical:{id}:{net}"),
            kind: "new_on_critical",
            severity: Severity::Warning,
            device_id: Some(id),
            title: format!("Appareil inconnu sur un réseau critique : {name}"),
            detail: format!(
                "{} sur {}. Validez-le s’il est légitime.",
                ip.unwrap_or_else(|| "IP inconnue".into()),
                cidr.unwrap_or(net)
            ),
        });
    }
    Ok(out)
}

/// A sensitive port that appeared after the baseline (a `port_opened` event exists) and is
/// still open.
fn rule_risky_port(tx: &Transaction, now: i64) -> rusqlite::Result<Vec<Condition>> {
    let risky: HashMap<u16, (&str, Severity)> =
        RISKY_PORTS.iter().map(|(p, l, s)| (*p, (*l, *s))).collect();
    let rows: Vec<(String, String)> = tx
        .prepare("SELECT id, ports FROM devices WHERE ports != '[]' AND id != 'self'")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut opened = tx.prepare(
        "SELECT MAX(ts) FROM device_events WHERE device_id = ?1 AND kind = 'port_opened'
           AND json_extract(data, '$.port') = ?2",
    )?;
    let mut out = Vec::new();
    for (id, ports) in rows {
        let ports: Vec<crate::scan::Port> = serde_json::from_str(&ports).unwrap_or_default();
        for p in ports.iter().filter(|p| p.proto == "tcp") {
            let Some((label, sev)) = risky.get(&p.port) else {
                continue;
            };
            let when: Option<i64> = opened.query_row(params![id, p.port], |r| r.get(0))?;
            let Some(when) = when else { continue };
            let name = name_of(tx, &id)?;
            out.push(Condition {
                key: format!("risky_port:{id}:{}", p.port),
                kind: "risky_port",
                severity: *sev,
                device_id: Some(id.clone()),
                title: format!("Port sensible ouvert sur {name} : {} ({label})", p.port),
                detail: format!(
                    "Apparu lors d’un scan approfondi il y a {}. Fermez-le s’il n’est pas voulu.",
                    ago(now - when)
                ),
            });
        }
    }
    Ok(out)
}

/// A port of a critical machine closed in the last week and has not come back.
fn rule_service_down(tx: &Transaction, now: i64) -> rusqlite::Result<Vec<Condition>> {
    let rows: Vec<(String, String, i64, i64)> = tx
        .prepare(
            "SELECT d.id, d.ports, CAST(json_extract(e.data, '$.port') AS INTEGER), MAX(e.ts)
             FROM device_events e JOIN devices d ON d.id = e.device_id
               JOIN annotations a ON a.device_id = d.id AND a.critical = 1
             WHERE e.kind = 'port_closed' AND e.ts >= ?1 AND d.status IN ('online', 'running')
             GROUP BY d.id, json_extract(e.data, '$.port')",
        )?
        .query_map([now - SERVICE_DOWN_WINDOW], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for (id, ports, port, ts) in rows {
        let ports: Vec<crate::scan::Port> = serde_json::from_str(&ports).unwrap_or_default();
        if ports.iter().any(|p| i64::from(p.port) == port) {
            continue;
        }
        let name = name_of(tx, &id)?;
        out.push(Condition {
            key: format!("service_down:{id}:{port}"),
            kind: "service_down",
            severity: Severity::Warning,
            device_id: Some(id),
            title: format!("Service arrêté sur {name} : port {port}"),
            detail: format!(
                "Le port {port} ne répond plus depuis {} sur une machine critique.",
                ago(now - ts)
            ),
        });
    }
    Ok(out)
}

/// The device currently holding `ip` (prefers online interfaces).
fn device_at(tx: &Transaction, ip: &str) -> rusqlite::Result<Option<String>> {
    tx.query_row(
        "SELECT device_id FROM interfaces WHERE ip = ?1 AND device_id != 'self'
         ORDER BY (status = 'online') DESC, last_seen DESC LIMIT 1",
        [ip],
        |r| r.get(0),
    )
    .optional()
}

/// IP conflicts, gateway ARP spoofing and gateway MAC replacement, from `arp_observations`.
///
/// Two MACs bound to one IP whose episodes overlap (`max(first_seen) <= min(last_seen)`), both
/// seen within `window`, means both answered for that IP over the same period: a conflict, or,
/// for a gateway IP, a possible ARP spoofing. A MAC that replaced another without overlap is a
/// normal DHCP reassignment, except for a gateway, where it is worth a look.
fn rule_arp(tx: &Transaction, now: i64, window: i64) -> rusqlite::Result<Vec<Condition>> {
    let gateways: HashSet<String> = tx
        .prepare("SELECT gateway FROM networks WHERE kind = 'subnet' AND gateway IS NOT NULL")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let proxies: HashSet<String> = tx
        .prepare(
            "SELECT mac FROM arp_observations WHERE last_seen >= ?1
             GROUP BY mac HAVING COUNT(DISTINCT ip) > ?2",
        )?
        .query_map(params![now - window, PROXY_ARP_THRESHOLD as i64], |r| {
            r.get(0)
        })?
        .collect::<Result<_, _>>()?;
    let horizon = now - window.max(GATEWAY_CHANGE_WINDOW);
    let rows: Vec<(String, String, i64, i64)> = tx
        .prepare(
            "SELECT ip, mac, first_seen, last_seen FROM arp_observations
             WHERE ip IN (SELECT ip FROM arp_observations WHERE last_seen >= ?1
                          GROUP BY ip HAVING COUNT(*) > 1)
               AND last_seen >= ?1
             ORDER BY ip, last_seen DESC",
        )?
        .query_map([horizon], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut by_ip: HashMap<String, Vec<(String, i64, i64)>> = HashMap::new();
    for (ip, mac, first, last) in rows {
        if !proxies.contains(&mac) {
            by_ip.entry(ip).or_default().push((mac, first, last));
        }
    }
    let mut ips: Vec<&String> = by_ip.keys().collect();
    ips.sort();
    let mut out = Vec::new();
    for ip in ips {
        let macs = &by_ip[ip];
        let is_gw = gateways.contains(ip);
        let recent: Vec<&(String, i64, i64)> =
            macs.iter().filter(|(_, _, l)| *l >= now - window).collect();
        let mut overlapping: Vec<&str> = Vec::new();
        for (i, a) in recent.iter().enumerate() {
            for b in recent.iter().skip(i + 1) {
                if a.1.max(b.1) <= a.2.min(b.2) {
                    overlapping.extend([a.0.as_str(), b.0.as_str()]);
                }
            }
        }
        overlapping.sort_unstable();
        overlapping.dedup();
        let device = device_at(tx, ip)?;
        if overlapping.len() > 1 {
            let list = overlapping.join(", ");
            out.push(if is_gw {
                Condition {
                    key: format!("gateway_spoof:{ip}"),
                    kind: "gateway_spoof",
                    severity: Severity::Critical,
                    device_id: device,
                    title: format!("Usurpation ARP possible de la passerelle {ip}"),
                    detail: format!(
                        "Plusieurs adresses MAC répondent pour la passerelle : {list}. Une machine du réseau peut intercepter le trafic."
                    ),
                }
            } else {
                Condition {
                    key: format!("ip_conflict:{ip}"),
                    kind: "ip_conflict",
                    severity: Severity::Warning,
                    device_id: device,
                    title: format!("Conflit d’adresse IP sur {ip}"),
                    detail: format!("Plusieurs adresses MAC répondent pour {ip} : {list}."),
                }
            });
        } else if is_gw && macs.len() > 1 {
            // Rows are ordered by last_seen desc: the first one is the current MAC.
            let (cur, cur_first, _) = &macs[0];
            if let Some((old, _, _)) = macs.iter().skip(1).find(|(_, _, l)| l <= cur_first) {
                out.push(Condition {
                    key: format!("gateway_mac_changed:{ip}:{cur}"),
                    kind: "gateway_mac_changed",
                    severity: Severity::Warning,
                    device_id: device,
                    title: format!("L’adresse MAC de la passerelle {ip} a changé"),
                    detail: format!(
                        "{old} → {cur}. Normal après un remplacement du routeur ; sinon, vérifiez le réseau."
                    ),
                });
            }
        }
    }
    Ok(out)
}

/// Certificates seen in the last week expire soon: D-30 info, D-7 warning, D-1 or expired
/// critical.
fn rule_cert_expiry(tx: &Transaction, now: i64) -> rusqlite::Result<Vec<Condition>> {
    let rows: Vec<(String, i64, Option<String>, i64)> = tx
        .prepare(
            "SELECT device_id, port, subject, not_after FROM tls_certs
             WHERE last_seen >= ?1 AND not_after <= ?2",
        )?
        .query_map(params![now - 7 * 86_400, now + 30 * 86_400], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for (dev, port, subject, not_after) in rows {
        let left = not_after - now;
        let days = (left + 86_399).div_euclid(86_400);
        let severity = match left {
            l if l <= 86_400 => Severity::Critical,
            l if l <= 7 * 86_400 => Severity::Warning,
            _ => Severity::Info,
        };
        let name = name_of(tx, &dev)?;
        let cn = subject.map(|s| format!(" ({s})")).unwrap_or_default();
        out.push(Condition {
            key: format!("cert_expiry:{dev}:{port}"),
            kind: "cert_expiry",
            severity,
            device_id: Some(dev),
            title: if left <= 0 {
                format!("Certificat expiré sur {name}, port {port}")
            } else {
                format!("Certificat de {name}, port {port} : expire dans {days} j (J-{days})")
            },
            detail: if left <= 0 {
                format!(
                    "Le certificat{cn} a expiré il y a {}. Les navigateurs le refusent.",
                    ago(-left)
                )
            } else {
                format!("Le certificat{cn} expire bientôt : pensez à le renouveler.")
            },
        });
    }
    Ok(out)
}

/// Every live condition, all rules together.
pub fn conditions(tx: &Transaction, now: i64, window: i64) -> rusqlite::Result<Vec<Condition>> {
    let mut all = rule_critical_down(tx, now)?;
    all.extend(rule_new_on_critical(tx, now, window)?);
    all.extend(rule_risky_port(tx, now)?);
    all.extend(rule_service_down(tx, now)?);
    all.extend(rule_arp(tx, now, window)?);
    all.extend(rule_cert_expiry(tx, now)?);
    Ok(all)
}

// ---------------------------------------------------------------- engine

/// Result of one evaluation: alerts that were opened (or escalated), and those resolved.
#[derive(Debug, Clone, Default)]
pub struct Evaluation {
    pub opened: Vec<AlertDto>,
    pub resolved: Vec<AlertDto>,
}

impl Evaluation {
    pub fn changed(&self) -> bool {
        !self.opened.is_empty() || !self.resolved.is_empty()
    }
}

/// Runs every rule and reconciles the `alerts` table. `window`: how recent an observation must
/// be to count (a few discovery intervals).
pub fn evaluate(conn: &mut Connection, now: i64, window: i64) -> anyhow::Result<Evaluation> {
    let tx = conn.transaction()?;
    let ev = evaluate_in(&tx, now, window)?;
    tx.commit()?;
    Ok(ev)
}

fn evaluate_in(tx: &Transaction, now: i64, window: i64) -> anyhow::Result<Evaluation> {
    let conds = conditions(tx, now, window)?;
    let live: HashMap<String, (i64, String, Option<String>)> = tx
        .prepare("SELECT key, id, severity, device_id FROM alerts WHERE status != 'resolved'")?
        .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))?
        .collect::<Result<_, _>>()?;
    let mut ev = Evaluation::default();
    let mut current: HashSet<&str> = HashSet::new();
    for c in &conds {
        if !current.insert(c.key.as_str()) {
            continue;
        }
        let id = match live.get(&c.key) {
            Some((id, sev, _)) => {
                let escalated = c.severity > Severity::parse(sev);
                tx.execute(
                    "UPDATE alerts SET severity = ?2, device_id = ?3, title = ?4, detail = ?5,
                       last_ts = ?6, status = CASE WHEN ?7 THEN 'open' ELSE status END
                     WHERE id = ?1",
                    params![
                        id,
                        c.severity.as_str(),
                        c.device_id,
                        c.title,
                        c.detail,
                        now,
                        escalated
                    ],
                )?;
                if !escalated {
                    continue;
                }
                *id
            }
            None => {
                tx.execute(
                    "INSERT INTO alerts (key, kind, severity, device_id, title, detail, first_ts, last_ts, status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 'open')",
                    params![
                        c.key,
                        c.kind,
                        c.severity.as_str(),
                        c.device_id,
                        c.title,
                        c.detail,
                        now
                    ],
                )?;
                tx.last_insert_rowid()
            }
        };
        if let Some(dev) = &c.device_id {
            event(
                tx,
                dev,
                now,
                "alert",
                &c.title,
                json!({ "alert": id, "kind": c.kind, "severity": c.severity.as_str() }),
            )?;
        }
        if let Some(a) = tx
            .query_row(
                &format!("SELECT {ALERT_COLS} FROM alerts WHERE id = ?1"),
                [id],
                alert_row,
            )
            .optional()?
        {
            ev.opened.push(a);
        }
    }
    for (key, (id, _, dev)) in &live {
        if current.contains(key.as_str()) {
            continue;
        }
        tx.execute(
            "UPDATE alerts SET status = 'resolved', resolved_ts = ?2 WHERE id = ?1",
            params![id, now],
        )?;
        let a = tx.query_row(
            &format!("SELECT {ALERT_COLS} FROM alerts WHERE id = ?1"),
            [id],
            alert_row,
        )?;
        if let Some(dev) = dev {
            event(
                tx,
                dev,
                now,
                "alert_resolved",
                &format!("Résolu : {}", a.title),
                json!({ "alert": id }),
            )?;
        }
        ev.resolved.push(a);
    }
    tx.execute(
        "DELETE FROM alerts WHERE status = 'resolved' AND resolved_ts < ?1",
        [now - ALERT_RETENTION_DAYS * 86_400],
    )?;
    Ok(ev)
}

// ---------------------------------------------------------------- maintenance

/// Durations a maintenance can last, in hours. There is no unlimited one.
pub const MAINTENANCE_HOURS: &[i64] = &[1, 4, 24];
/// How far the clock may step back during a maintenance without ending it.
const CLOCK_TOLERANCE: i64 = 300;
/// Settings-table key: device id → [`Span`].
const MAINTENANCE_KEY: &str = "alerts.maintenance";
/// End written by [`stop_maintenance`]: the next [`tick`] closes it.
const STOPPED: i64 = 0;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Span {
    from: i64,
    until: i64,
}

impl Span {
    /// A clock set back to before the start ends the maintenance, so a machine without a hardware
    /// clock is not silenced for days. A smaller step back still extends it by that step.
    fn contains(self, now: i64) -> bool {
        self.from - CLOCK_TOLERANCE <= now && now < self.until
    }
}

type Maintenance = BTreeMap<String, Span>;

fn load_maintenance(c: &Connection) -> anyhow::Result<Maintenance> {
    Ok(query::get_kv(c, MAINTENANCE_KEY)?.unwrap_or_default())
}

/// Devices in maintenance now, with the end of each.
pub fn maintenance(c: &Connection, now: i64) -> anyhow::Result<BTreeMap<String, i64>> {
    Ok(active_maintenance(c, now)?
        .into_iter()
        .map(|(id, s)| (id, s.until))
        .collect())
}

fn active_maintenance(c: &Connection, now: i64) -> anyhow::Result<Maintenance> {
    let mut m = load_maintenance(c)?;
    m.retain(|_, s| s.contains(now));
    Ok(m)
}

/// Starts (or restarts) a maintenance of `hours`, one of [`MAINTENANCE_HOURS`]. Returns its end.
pub fn start_maintenance(c: &Connection, id: &str, hours: i64, now: i64) -> anyhow::Result<i64> {
    anyhow::ensure!(
        MAINTENANCE_HOURS.contains(&hours),
        "invalid maintenance duration"
    );
    let until = now + hours * 3600;
    let mut m = load_maintenance(c)?;
    m.insert(id.to_string(), Span { from: now, until });
    query::set_kv(c, MAINTENANCE_KEY, &m)?;
    Ok(until)
}

/// Asks for the end of a maintenance, closed by the next [`tick`]. `false`: there is none.
pub fn stop_maintenance(c: &Connection, id: &str, now: i64) -> anyhow::Result<bool> {
    let mut m = load_maintenance(c)?;
    match m.get_mut(id) {
        Some(s) if s.contains(now) => s.until = STOPPED,
        _ => return Ok(false),
    }
    query::set_kv(c, MAINTENANCE_KEY, &m)?;
    Ok(true)
}

/// Whether a maintenance of the device keeps this alert from being sent. Security never waits.
fn muted(m: &Maintenance, a: &AlertDto) -> bool {
    !SECURITY_KINDS.contains(&a.kind.as_str())
        && a.device_id.as_ref().is_some_and(|d| m.contains_key(d))
}

/// A maintenance that is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    pub name: String,
    /// Stopped by the user before its end.
    pub stopped: bool,
}

/// One round of the engine: what changed, and what is to be sent.
#[derive(Debug, Default)]
pub struct Round {
    pub changes: Evaluation,
    /// Maintenances that ended since the last round.
    pub ended: Vec<Ended>,
    /// What to send: the changes that are not muted, and the alerts still open on a device
    /// whose maintenance ended.
    pub send: Evaluation,
}

/// Runs the rules, closes finished maintenances and decides what is sent. All or nothing: a
/// failed round leaves its alerts new for the next one.
pub fn tick(c: &mut Connection, now: i64, window: i64) -> anyhow::Result<Round> {
    let tx = c.transaction()?;
    let changes = evaluate_in(&tx, now, window)?;
    let (active, over): (Maintenance, Maintenance) = load_maintenance(&tx)?
        .into_iter()
        .partition(|(_, s)| s.contains(now));
    let mut send = changes.clone();
    send.opened.retain(|a| !muted(&active, a));
    send.resolved.retain(|a| !muted(&active, a));
    let mut ended = Vec::new();
    if !over.is_empty() {
        let sent: HashSet<i64> = send.opened.iter().map(|a| a.id).collect();
        let late = list(&tx, true, i64::MAX)?
            .into_iter()
            .filter(|a| a.status == "open" && muted(&over, a) && !sent.contains(&a.id));
        send.opened.extend(late);
        for (id, s) in &over {
            ended.push(Ended {
                name: name_of(&tx, id)?,
                stopped: s.until == STOPPED,
            });
        }
        query::set_kv(&tx, MAINTENANCE_KEY, &active)?;
    }
    tx.commit()?;
    Ok(Round {
        changes,
        ended,
        send,
    })
}

// ---------------------------------------------------------------- queries

pub fn list(c: &Connection, live_only: bool, limit: i64) -> anyhow::Result<Vec<AlertDto>> {
    let filter = if live_only {
        "WHERE status != 'resolved'"
    } else {
        ""
    };
    let mut st = c.prepare(&format!(
        "SELECT {ALERT_COLS} FROM alerts {filter}
         ORDER BY (status = 'resolved'), CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END,
                  last_ts DESC LIMIT ?1"
    ))?;
    Ok(st
        .query_map([limit], alert_row)?
        .collect::<Result<_, _>>()?)
}

/// Ignores a live alert: it stays listed until its condition clears, but no longer counts as
/// unread. It comes back by itself if it gets worse (see [`evaluate`]). Returns `false` if there
/// is no such open alert.
pub fn ack(c: &Connection, id: i64, now: i64) -> anyhow::Result<bool> {
    Ok(c.execute(
        "UPDATE alerts SET status = 'acked', acked_ts = ?2 WHERE id = ?1 AND status = 'open'",
        params![id, now],
    )? > 0)
}

/// Severity of an open alert, `None` if there is no such open alert.
pub fn open_severity(c: &Connection, id: i64) -> anyhow::Result<Option<Severity>> {
    Ok(c.query_row(
        "SELECT severity FROM alerts WHERE id = ?1 AND status = 'open'",
        [id],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|s| Severity::parse(&s)))
}

/// Undoes [`ack`]. Returns `false` if there is no such ignored alert.
pub fn restore(c: &Connection, id: i64) -> anyhow::Result<bool> {
    Ok(c.execute(
        "UPDATE alerts SET status = 'open', acked_ts = NULL WHERE id = ?1 AND status = 'acked'",
        [id],
    )? > 0)
}

/// Worst live alert per device, and whether one of them is about security.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DeviceHealth {
    /// Worst live alert severity, `None` when the device has no live alert.
    pub alert: Option<Severity>,
    /// Worst live *security* alert severity.
    pub security: Option<Severity>,
    /// Live alerts not acknowledged yet.
    pub unread: u32,
}

pub fn device_health(c: &Connection) -> anyhow::Result<HashMap<String, DeviceHealth>> {
    let mut st = c.prepare(
        "SELECT device_id, kind, severity, status FROM alerts
         WHERE status != 'resolved' AND device_id IS NOT NULL",
    )?;
    let mut out: HashMap<String, DeviceHealth> = HashMap::new();
    for row in st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })? {
        let (dev, kind, sev, status) = row?;
        let sev = Severity::parse(&sev);
        let h = out.entry(dev).or_default();
        h.alert = h.alert.max(Some(sev));
        if SECURITY_KINDS.contains(&kind.as_str()) {
            h.security = h.security.max(Some(sev));
        }
        if status == "open" {
            h.unread += 1;
        }
    }
    Ok(out)
}

/// Counts of live alerts by severity.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct AlertCounts {
    pub critical: u32,
    pub warning: u32,
    pub info: u32,
    pub unread: u32,
    /// Alerts asking for attention: neither ignored nor waiting for the end of a maintenance.
    pub active: u32,
}

/// [`counts`], with the active alerts.
pub fn counts_at(c: &Connection, now: i64) -> anyhow::Result<AlertCounts> {
    let m = active_maintenance(c, now)?;
    let mut n = counts(c)?;
    for a in list(c, true, i64::MAX)? {
        if a.status == "open" && !muted(&m, &a) {
            n.active += 1;
        }
    }
    Ok(n)
}

pub fn counts(c: &Connection) -> anyhow::Result<AlertCounts> {
    let mut st = c.prepare("SELECT severity, status FROM alerts WHERE status != 'resolved'")?;
    let mut n = AlertCounts::default();
    for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (sev, status) = row?;
        match Severity::parse(&sev) {
            Severity::Critical => n.critical += 1,
            Severity::Warning => n.warning += 1,
            Severity::Info => n.info += 1,
        }
        if status == "open" {
            n.unread += 1;
        }
    }
    Ok(n)
}

// ---------------------------------------------------------------- network policies

#[derive(Debug, Clone, Default, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub critical: bool,
    /// DHCP servers allowed on this network (IPv4). Empty: the gateway only.
    #[serde(default)]
    pub dhcp_servers: Vec<std::net::Ipv4Addr>,
}

pub fn load_policies(c: &Connection) -> anyhow::Result<HashMap<String, NetworkPolicy>> {
    let mut st = c.prepare("SELECT network_id, critical, dhcp_servers FROM network_policies")?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            NetworkPolicy {
                critical: r.get(1)?,
                dhcp_servers: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
            },
        ))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn save_policy(
    c: &Connection,
    network: &str,
    p: &NetworkPolicy,
    now: i64,
) -> anyhow::Result<()> {
    c.execute(
        "INSERT INTO network_policies (network_id, critical, dhcp_servers, updated) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(network_id) DO UPDATE SET critical = excluded.critical,
           dhcp_servers = excluded.dhcp_servers, updated = excluded.updated",
        params![network, p.critical, serde_json::to_string(&p.dhcp_servers)?, now],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        observe::{ArpSource, Batch, Observation},
        store::{observe::record, schema},
    };

    const W: i64 = 900;

    fn db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        schema::configure(&c, false).unwrap();
        schema::migrate(&mut c).unwrap();
        c.execute_batch(
            "INSERT INTO networks (id, kind, cidr, gateway, last_seen)
               VALUES ('subnet:10.0.0.0/24', 'subnet', '10.0.0.0/24', '10.0.0.1', 0);",
        )
        .unwrap();
        c
    }

    fn host(c: &Connection, id: &str, ip: &str, status: &str, ports: &str) {
        c.execute(
            "INSERT INTO devices (id, kind, name, status, ports, first_seen, last_seen)
             VALUES (?1, 'host', ?1, ?2, ?3, 0, 0)",
            params![id, status, ports],
        )
        .unwrap();
        c.execute(
            "INSERT INTO interfaces (device_id, network_id, ip, status, last_seen)
             VALUES (?1, 'subnet:10.0.0.0/24', ?2, ?3, 1000)",
            params![id, ip, status],
        )
        .unwrap();
    }

    fn annotate(c: &Connection, id: &str, critical: bool, approved: bool) {
        c.execute(
            "INSERT OR REPLACE INTO annotations (device_id, critical, approved, updated) VALUES (?1, ?2, ?3, 0)",
            params![id, critical, approved],
        )
        .unwrap();
    }

    fn arp(c: &mut Connection, ts: i64, ip: &str, mac: &str) {
        let b = Batch::local(
            ts,
            vec![Observation::ArpBinding {
                ip: ip.parse().unwrap(),
                mac: mac.into(),
                source: ArpSource::Sweep,
            }],
        );
        record(c, &b, W).unwrap();
    }

    fn live(c: &Connection) -> Vec<AlertDto> {
        list(c, true, 100).unwrap()
    }

    #[test]
    fn critical_machine_down_after_two_minutes_then_resolves() {
        let mut c = db();
        host(&c, "nas", "10.0.0.10", "offline", "[]");
        annotate(&c, "nas", true, true);
        c.execute(
            "INSERT INTO device_events (device_id, ts, kind, message) VALUES ('nas', 1000, 'offline', '')",
            [],
        )
        .unwrap();
        assert!(evaluate(&mut c, 1060, W).unwrap().opened.is_empty());
        let ev = evaluate(&mut c, 1130, W).unwrap();
        assert_eq!(ev.opened.len(), 1);
        assert_eq!(ev.opened[0].severity, Severity::Critical);
        assert_eq!(ev.opened[0].kind, "critical_down");
        // Still down: refreshed, not re-opened.
        assert!(evaluate(&mut c, 1200, W).unwrap().opened.is_empty());
        assert_eq!(live(&c).len(), 1);
        assert_eq!(
            device_health(&c).unwrap()["nas"].alert,
            Some(Severity::Critical)
        );
        // Back online: resolved, and the history says so.
        c.execute("UPDATE devices SET status = 'online' WHERE id = 'nas'", [])
            .unwrap();
        assert_eq!(evaluate(&mut c, 1230, W).unwrap().resolved.len(), 1);
        assert!(live(&c).is_empty());
        let kinds: Vec<String> = c
            .prepare("SELECT kind FROM device_events WHERE device_id = 'nas' ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(kinds, ["offline", "alert", "alert_resolved"]);
    }

    #[test]
    fn non_critical_machines_never_alert_when_down() {
        let mut c = db();
        host(&c, "tv", "10.0.0.20", "offline", "[]");
        annotate(&c, "tv", false, true);
        assert!(evaluate(&mut c, 10_000, W).unwrap().opened.is_empty());
    }

    #[test]
    fn overlapping_macs_are_a_conflict_but_a_reassignment_is_not() {
        let mut c = db();
        host(&c, "pc", "10.0.0.30", "online", "[]");
        // DHCP reassignment: A then B, no overlap.
        arp(&mut c, 1000, "10.0.0.30", "aa:00:00:00:00:01");
        arp(&mut c, 1300, "10.0.0.30", "aa:00:00:00:00:02");
        assert!(evaluate(&mut c, 1300, W).unwrap().opened.is_empty());
        // A answers again while B is still around: both claim the IP.
        arp(&mut c, 1600, "10.0.0.30", "aa:00:00:00:00:01");
        let ev = evaluate(&mut c, 1600, W).unwrap();
        assert_eq!(ev.opened.len(), 1);
        assert_eq!(ev.opened[0].kind, "ip_conflict");
        assert_eq!(ev.opened[0].device_id.as_deref(), Some("pc"));
        // B goes quiet for longer than the window: resolved.
        arp(&mut c, 2600, "10.0.0.30", "aa:00:00:00:00:01");
        assert_eq!(evaluate(&mut c, 2600, W).unwrap().resolved.len(), 1);
    }

    #[test]
    fn gateway_spoofing_is_critical_and_replacement_is_a_warning() {
        let mut c = db();
        host(&c, "gw", "10.0.0.1", "online", "[]");
        arp(&mut c, 1000, "10.0.0.1", "00:00:00:00:00:a1");
        arp(&mut c, 1300, "10.0.0.1", "00:00:00:00:00:a2");
        let ev = evaluate(&mut c, 1300, W).unwrap();
        assert_eq!(ev.opened.len(), 1);
        assert_eq!(ev.opened[0].kind, "gateway_mac_changed");
        assert_eq!(ev.opened[0].severity, Severity::Warning);
        arp(&mut c, 1400, "10.0.0.1", "00:00:00:00:00:a1");
        let ev = evaluate(&mut c, 1400, W).unwrap();
        assert_eq!(ev.opened.len(), 1);
        assert_eq!(ev.opened[0].kind, "gateway_spoof");
        assert_eq!(ev.opened[0].severity, Severity::Critical);
        assert_eq!(
            device_health(&c).unwrap()["gw"].security,
            Some(Severity::Critical)
        );
    }

    #[test]
    fn proxy_arp_macs_do_not_raise_conflicts() {
        let mut c = db();
        let ext = "aa:aa:aa:aa:aa:aa";
        for i in 100..112 {
            arp(&mut c, 1000, &format!("10.0.0.{i}"), ext);
        }
        arp(&mut c, 1000, "10.0.0.105", "bb:bb:bb:bb:bb:bb");
        arp(&mut c, 1200, "10.0.0.105", ext);
        assert!(evaluate(&mut c, 1200, W).unwrap().opened.is_empty());
    }

    #[test]
    fn risky_port_alerts_only_after_the_baseline() {
        let mut c = db();
        host(
            &c,
            "srv",
            "10.0.0.40",
            "online",
            r#"[{"port":3389,"proto":"tcp"}]"#,
        );
        host(
            &c,
            "nas",
            "10.0.0.41",
            "online",
            r#"[{"port":445,"proto":"tcp"}]"#,
        );
        // NAS had SMB from the first deep scan: no event, no alert.
        c.execute(
            "INSERT INTO device_events (device_id, ts, kind, message, data)
             VALUES ('srv', 500, 'port_opened', '', '{\"port\":3389,\"proto\":\"tcp\"}')",
            [],
        )
        .unwrap();
        let ev = evaluate(&mut c, 1000, W).unwrap();
        assert_eq!(ev.opened.len(), 1);
        assert_eq!(ev.opened[0].key, "risky_port:srv:3389");
        // Closed again: resolved.
        c.execute("UPDATE devices SET ports = '[]' WHERE id = 'srv'", [])
            .unwrap();
        assert_eq!(evaluate(&mut c, 1100, W).unwrap().resolved.len(), 1);
    }

    #[test]
    fn service_down_on_critical_machine() {
        let mut c = db();
        host(
            &c,
            "web",
            "10.0.0.50",
            "online",
            r#"[{"port":22,"proto":"tcp"}]"#,
        );
        annotate(&c, "web", true, true);
        c.execute(
            "INSERT INTO device_events (device_id, ts, kind, message, data)
             VALUES ('web', 900, 'port_closed', '', '{\"port\":443,\"proto\":\"tcp\"}')",
            [],
        )
        .unwrap();
        let ev = evaluate(&mut c, 1000, W).unwrap();
        assert_eq!(ev.opened.len(), 1);
        assert_eq!(ev.opened[0].kind, "service_down");
        c.execute(
            "UPDATE devices SET ports = '[{\"port\":22,\"proto\":\"tcp\"},{\"port\":443,\"proto\":\"tcp\"}]' WHERE id = 'web'",
            [],
        )
        .unwrap();
        assert_eq!(evaluate(&mut c, 1100, W).unwrap().resolved.len(), 1);
    }

    #[test]
    fn unknown_device_on_critical_network_until_approved() {
        let mut c = db();
        host(&c, "rogue", "10.0.0.60", "online", "[]");
        assert!(evaluate(&mut c, 1000, W).unwrap().opened.is_empty());
        save_policy(
            &c,
            "subnet:10.0.0.0/24",
            &NetworkPolicy {
                critical: true,
                dhcp_servers: vec![],
            },
            1000,
        )
        .unwrap();
        let ev = evaluate(&mut c, 1000, W).unwrap();
        assert_eq!(ev.opened.len(), 1);
        assert_eq!(ev.opened[0].kind, "new_on_critical");
        // Acknowledged: still live but read.
        assert!(ack(&c, ev.opened[0].id, 1010).unwrap());
        assert!(!ack(&c, ev.opened[0].id, 1010).unwrap());
        assert_eq!(counts(&c).unwrap().unread, 0);
        assert_eq!(counts(&c).unwrap().warning, 1);
        annotate(&c, "rogue", false, true);
        assert_eq!(evaluate(&mut c, 1100, W).unwrap().resolved.len(), 1);
    }

    #[test]
    fn certificate_expiry_countdown() {
        let mut c = db();
        host(&c, "nas", "10.0.0.10", "online", "[]");
        let day = 86_400;
        let now = 100 * day;
        c.execute(
            "INSERT INTO tls_certs (device_id, port, subject, not_before, not_after, self_signed, sha256, first_seen, last_seen)
             VALUES ('nas', 5001, 'nas.home.lan', 0, ?1, 1, 'aa', ?2, ?2)",
            params![now + 40 * day, now],
        )
        .unwrap();
        assert!(evaluate(&mut c, now, W).unwrap().opened.is_empty());
        let at = |c: &mut Connection, t: i64| evaluate(c, t, W).unwrap();
        // Keep the certificate "seen" while time passes.
        let seen = |c: &Connection, t: i64| {
            c.execute("UPDATE tls_certs SET last_seen = ?1", [t])
                .unwrap();
        };
        let t30 = now + 10 * day + 1; // 29.99 days left
        seen(&c, t30);
        let ev = at(&mut c, t30);
        assert_eq!(ev.opened.len(), 1);
        assert_eq!(ev.opened[0].severity, Severity::Info);
        assert!(
            ev.opened[0].title.contains("J-30"),
            "{}",
            ev.opened[0].title
        );
        let t7 = now + 33 * day + 1;
        seen(&c, t7);
        let ev = at(&mut c, t7);
        assert_eq!(ev.opened.len(), 1, "escalation is reported");
        assert_eq!(ev.opened[0].severity, Severity::Warning);
        let t1 = now + 39 * day + 1;
        seen(&c, t1);
        assert_eq!(at(&mut c, t1).opened[0].severity, Severity::Critical);
        let expired = now + 41 * day;
        seen(&c, expired);
        let rows = list(&c, true, 10).unwrap();
        at(&mut c, expired);
        let rows2 = list(&c, true, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows2[0].title.contains("expiré"));
        // Renewed: resolved.
        c.execute(
            "UPDATE tls_certs SET not_after = ?1, sha256 = 'bb'",
            [expired + 90 * day],
        )
        .unwrap();
        assert_eq!(at(&mut c, expired + 10).resolved.len(), 1);
    }

    /// Puts a certificate expiring in `days` on a device.
    fn cert(c: &Connection, id: &str, now: i64, days: i64) {
        c.execute(
            "INSERT OR REPLACE INTO tls_certs (device_id, port, subject, not_before, not_after, self_signed, sha256, first_seen, last_seen)
             VALUES (?1, 443, 'x', 0, ?2, 1, 'aa', ?3, ?3)",
            params![id, now + days * 86_400, now],
        )
        .unwrap();
    }

    /// Makes a sensitive port appear on a device.
    fn telnet(c: &Connection, id: &str, now: i64) {
        c.execute(
            r#"UPDATE devices SET ports = '[{"port":23,"proto":"tcp"}]' WHERE id = ?1"#,
            [id],
        )
        .unwrap();
        c.execute(
            r#"INSERT INTO device_events (device_id, ts, kind, message, data)
               VALUES (?1, ?2, 'port_opened', '', '{"port":23}')"#,
            params![id, now],
        )
        .unwrap();
    }

    const T0: i64 = 1_000_000;

    #[test]
    fn ignored_alert_stays_listed_and_can_be_restored() {
        let mut c = db();
        host(&c, "nas", "10.0.0.10", "online", "[]");
        cert(&c, "nas", T0, 20);
        let id = tick(&mut c, T0, W).unwrap().send.opened[0].id;
        assert!(!restore(&c, id).unwrap(), "not ignored yet");
        assert!(ack(&c, id, T0).unwrap());
        // The same condition keeps it ignored, and listed.
        let r = tick(&mut c, T0 + 30, W).unwrap();
        assert!(r.send.opened.is_empty() && r.changes.opened.is_empty());
        assert_eq!(list(&c, true, 10).unwrap()[0].status, "acked");
        assert_eq!(counts_at(&c, T0).unwrap().active, 0);
        assert!(restore(&c, id).unwrap());
        let a = &list(&c, true, 10).unwrap()[0];
        assert_eq!((a.status.as_str(), a.acked_ts), ("open", None));
        assert_eq!(counts_at(&c, T0).unwrap().active, 1);
    }

    #[test]
    fn ignored_alert_comes_back_only_when_it_gets_worse() {
        let mut c = db();
        host(&c, "nas", "10.0.0.10", "online", "[]");
        cert(&c, "nas", T0, 5);
        let id = tick(&mut c, T0, W).unwrap().send.opened[0].id;
        ack(&c, id, T0).unwrap();
        cert(&c, "nas", T0, 20); // Less severe: still ignored.
        assert!(tick(&mut c, T0 + 30, W).unwrap().send.opened.is_empty());
        assert_eq!(list(&c, true, 10).unwrap()[0].status, "acked");
        cert(&c, "nas", T0, 0);
        let r = tick(&mut c, T0 + 60, W).unwrap();
        assert_eq!(r.send.opened.len(), 1);
        assert_eq!(r.send.opened[0].id, id);
        assert_eq!(r.send.opened[0].status, "open");
        assert_eq!(r.send.opened[0].severity, Severity::Critical);
    }

    #[test]
    fn maintenance_mutes_its_device_only_and_never_security() {
        let mut c = db();
        host(&c, "nas", "10.0.0.10", "online", "[]");
        host(&c, "pi", "10.0.0.11", "online", "[]");
        start_maintenance(&c, "nas", 1, T0).unwrap();
        cert(&c, "nas", T0, 5);
        cert(&c, "pi", T0, 5);
        telnet(&c, "nas", T0);
        let r = tick(&mut c, T0 + 10, W).unwrap();
        assert_eq!(r.changes.opened.len(), 3, "everything is recorded");
        let mut sent: Vec<_> = r
            .send
            .opened
            .iter()
            .map(|a| (a.device_id.as_deref().unwrap(), a.kind.as_str()))
            .collect();
        sent.sort_unstable();
        assert_eq!(sent, [("nas", "risky_port"), ("pi", "cert_expiry")]);
        assert_eq!(counts_at(&c, T0 + 10).unwrap().active, 2);

        // An unknown device on a critical network is sent too.
        c.execute(
            "INSERT INTO network_policies (network_id, critical, dhcp_servers, updated)
             VALUES ('subnet:10.0.0.0/24', 1, '[]', 0)",
            [],
        )
        .unwrap();
        c.execute("UPDATE interfaces SET last_seen = ?1", [T0])
            .unwrap();
        let r = tick(&mut c, T0 + 20, W).unwrap();
        assert!(
            r.send
                .opened
                .iter()
                .any(|a| a.kind == "new_on_critical" && a.device_id.as_deref() == Some("nas"))
        );
        // Resolutions are muted the same way.
        c.execute("DELETE FROM tls_certs", []).unwrap();
        let r = tick(&mut c, T0 + 30, W).unwrap();
        assert_eq!(r.changes.resolved.len(), 2);
        assert_eq!(r.send.resolved.len(), 1);
        assert_eq!(r.send.resolved[0].device_id.as_deref(), Some("pi"));
    }

    #[test]
    fn end_of_maintenance_sends_what_is_still_active_once() {
        let mut c = db();
        for (id, ip) in [("a", "10.0.0.10"), ("b", "10.0.0.11"), ("c", "10.0.0.12")] {
            host(&c, id, ip, "online", "[]");
            start_maintenance(&c, id, 1, T0).unwrap();
            cert(&c, id, T0, 5);
        }
        telnet(&c, "a", T0);
        let r = tick(&mut c, T0 + 10, W).unwrap();
        assert_eq!(r.send.opened.len(), 1, "security only");
        let of = |dev: &str| {
            r.changes
                .opened
                .iter()
                .find(|a| a.device_id.as_deref() == Some(dev) && a.kind == "cert_expiry")
                .unwrap()
                .id
        };
        // b: ignored meanwhile; c: fixed meanwhile.
        ack(&c, of("b"), T0 + 20).unwrap();
        c.execute("DELETE FROM tls_certs WHERE device_id = 'c'", [])
            .unwrap();
        assert!(tick(&mut c, T0 + 3599, W).unwrap().ended.is_empty());

        let end = tick(&mut c, T0 + 3600, W).unwrap();
        assert_eq!(end.ended.len(), 3);
        assert!(end.ended.iter().all(|e| !e.stopped));
        let sent: Vec<i64> = end.send.opened.iter().map(|a| a.id).collect();
        assert_eq!(sent, [of("a")]);
        assert!(maintenance(&c, T0 + 3600).unwrap().is_empty());
        let after = tick(&mut c, T0 + 3630, W).unwrap();
        assert!(after.ended.is_empty() && after.send.opened.is_empty());
    }

    #[test]
    fn alert_opened_as_the_maintenance_ends_is_sent_once() {
        let mut c = db();
        host(&c, "nas", "10.0.0.10", "online", "[]");
        start_maintenance(&c, "nas", 1, T0).unwrap();
        cert(&c, "nas", T0, 5);
        let r = tick(&mut c, T0 + 3600, W).unwrap();
        assert_eq!((r.ended.len(), r.send.opened.len()), (1, 1));
    }

    #[test]
    fn maintenance_is_bounded_and_can_be_stopped() {
        let mut c = db();
        host(&c, "nas", "10.0.0.10", "online", "[]");
        for h in [-1, 0, 2, 25, i64::MAX] {
            assert!(start_maintenance(&c, "nas", h, T0).is_err(), "{h}");
        }
        assert_eq!(
            start_maintenance(&c, "nas", 24, T0).unwrap(),
            T0 + 24 * 3600
        );
        // The clock went back: the maintenance does not get longer, but a small step is ignored.
        for (back, active) in [(86_400, false), (7200, false), (2, true)] {
            assert_eq!(maintenance(&c, T0 - back).unwrap().len(), active as usize);
        }
        cert(&c, "nas", T0, 5);
        assert!(tick(&mut c, T0 + 10, W).unwrap().send.opened.is_empty());
        assert!(stop_maintenance(&c, "nas", T0 + 20).unwrap());
        assert!(!stop_maintenance(&c, "nas", T0 + 20).unwrap());
        let r = tick(&mut c, T0 + 20, W).unwrap();
        assert_eq!(
            r.ended,
            [Ended {
                name: "nas".into(),
                stopped: true
            }]
        );
        assert_eq!(r.send.opened.len(), 1);
    }

    #[test]
    fn a_failed_round_does_not_lose_its_alerts() {
        let mut c = db();
        host(&c, "nas", "10.0.0.10", "online", "[]");
        cert(&c, "nas", T0, 5);
        c.execute_batch("ALTER TABLE settings RENAME TO settings_away")
            .unwrap();
        assert!(tick(&mut c, T0, W).is_err());
        c.execute_batch("ALTER TABLE settings_away RENAME TO settings")
            .unwrap();
        assert_eq!(tick(&mut c, T0 + 30, W).unwrap().send.opened.len(), 1);
    }
}
