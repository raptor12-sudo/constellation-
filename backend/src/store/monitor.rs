//! Availability and latency of hosts, from what the discovery scans actually saw.
//!
//! Availability is rebuilt from the `online` / `offline` / `new` events written by
//! `ingest_fast`; latency comes from nmap's smoothed round-trip time (`<times srtt>`),
//! stored per scan in `latency_samples` for [`RETENTION_DAYS`].

use std::collections::HashMap;

use rusqlite::{Connection, Transaction, params};
use serde::Serialize;

use crate::scan::HostObs;

pub const RETENTION_DAYS: i64 = 7;
/// Points per latency series sent to the browser.
const BUCKETS: i64 = 48;

/// Stores one latency sample per observed host that nmap timed.
pub fn record(tx: &Transaction, hosts: &[HostObs], now: i64) -> rusqlite::Result<usize> {
    let mut find = tx.prepare_cached(
        "SELECT i.device_id FROM interfaces i
           JOIN devices d ON d.id = i.device_id
           JOIN networks n ON n.id = i.network_id
          WHERE i.ip = ?1 AND d.kind = 'host' AND n.kind = 'subnet' AND i.status = 'online'
          LIMIT 1",
    )?;
    let mut ins = tx.prepare_cached(
        "INSERT INTO latency_samples (device_id, ts, rtt_us) VALUES (?1, ?2, ?3)",
    )?;
    let mut n = 0;
    for h in hosts {
        let Some(rtt) = h.rtt_us else { continue };
        let id: Option<String> = find
            .query_row([h.ip.to_string()], |r| r.get(0))
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                e => Err(e),
            })?;
        if let Some(id) = id {
            ins.execute(params![id, now, rtt])?;
            n += 1;
        }
    }
    tx.execute(
        "DELETE FROM latency_samples WHERE ts < ?1",
        [now - RETENTION_DAYS * 86_400],
    )?;
    Ok(n)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Latency {
    pub last: u32,
    pub avg: u32,
    pub min: u32,
    pub max: u32,
    pub p95: u32,
    pub samples: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostHealth {
    pub id: String,
    pub name: Option<String>,
    pub ip: Option<String>,
    pub status: String,
    /// Share of the observed time the host answered, 0..1. `None` when not observed yet.
    pub uptime: Option<f64>,
    /// Seconds of the window during which the host was known.
    pub observed: i64,
    /// Up/down transitions inside the window.
    pub changes: usize,
    pub last_change: Option<i64>,
    pub latency: Option<Latency>,
    /// `[bucket start, mean rtt in µs]`, oldest first, only buckets with samples.
    pub series: Vec<(i64, u32)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub from: i64,
    pub to: i64,
    /// Discovery scans that finished in the window: the resolution of the data.
    pub scans: i64,
    pub hosts: Vec<HostHealth>,
}

/// Up time of one host over `[from, to]`, from its transitions (oldest first).
///
/// The state before the first event is the opposite of what that event reports; without
/// any event the current status held for the whole window.
pub fn uptime(events: &[(i64, String)], status_up: bool, start: i64, to: i64) -> (i64, i64) {
    let mut up = match events.first() {
        Some((_, k)) => k == "offline",
        None => status_up,
    };
    let mut t = start;
    let mut up_secs = 0;
    for (ts, kind) in events {
        let ts = (*ts).clamp(start, to);
        if up {
            up_secs += ts - t;
        }
        t = ts;
        up = kind != "offline";
    }
    if up {
        up_secs += to - t;
    }
    (up_secs, to - start)
}

fn stats(mut v: Vec<u32>, last: u32) -> Option<Latency> {
    if v.is_empty() {
        return None;
    }
    let sum: u64 = v.iter().map(|x| u64::from(*x)).sum();
    let avg = u32::try_from(sum / v.len() as u64).unwrap_or(u32::MAX);
    v.sort_unstable();
    let p95 = v[((v.len() - 1) * 95) / 100];
    Some(Latency {
        last,
        avg,
        min: v[0],
        max: v[v.len() - 1],
        p95,
        samples: v.len(),
    })
}

/// (id, name, status, first_seen, ip)
type HostRow = (String, Option<String>, String, i64, Option<String>);

pub fn report(c: &Connection, now: i64, hours: i64) -> rusqlite::Result<Report> {
    let from = now - hours * 3600;
    let hosts: Vec<HostRow> = c
        .prepare(
            "SELECT d.id, COALESCE(d.name, d.hostname), d.status, d.first_seen,
                    (SELECT i.ip FROM interfaces i WHERE i.device_id = d.id AND i.ip IS NOT NULL
                      ORDER BY i.status = 'online' DESC, i.last_seen DESC LIMIT 1)
               FROM devices d
              WHERE d.kind = 'host' AND d.id != 'self'",
        )?
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;

    let mut events: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    let mut st = c.prepare(
        "SELECT device_id, ts, kind FROM device_events
          WHERE ts >= ?1 AND kind IN ('online', 'offline', 'new') ORDER BY ts, id",
    )?;
    for row in st.query_map([from], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
        ))
    })? {
        let (id, ts, kind) = row?;
        events.entry(id).or_default().push((ts, kind));
    }

    let mut samples: HashMap<String, Vec<(i64, u32)>> = HashMap::new();
    let mut st =
        c.prepare("SELECT device_id, ts, rtt_us FROM latency_samples WHERE ts >= ?1 ORDER BY ts")?;
    for row in st.query_map([from], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, u32>(2)?,
        ))
    })? {
        let (id, ts, rtt) = row?;
        samples.entry(id).or_default().push((ts, rtt));
    }

    let scans: i64 = c.query_row(
        "SELECT COUNT(*) FROM scans WHERE type = 'fast' AND status = 'done' AND finished >= ?1",
        [from],
        |r| r.get(0),
    )?;

    let width = ((now - from) / BUCKETS).max(1);
    let mut out: Vec<HostHealth> = hosts
        .into_iter()
        .map(|(id, name, status, first_seen, ip)| {
            let ev = events.remove(&id).unwrap_or_default();
            let start = from.max(first_seen).min(now);
            let (up, total) = uptime(&ev, status == "online", start, now);
            let s = samples.remove(&id).unwrap_or_default();
            let last = s.last().map(|x| x.1).unwrap_or(0);
            let mut buckets: Vec<(i64, u64, u64)> = Vec::new();
            for (ts, rtt) in &s {
                let b = from + ((ts - from) / width) * width;
                match buckets.last_mut() {
                    Some(last) if last.0 == b => {
                        last.1 += u64::from(*rtt);
                        last.2 += 1;
                    }
                    _ => buckets.push((b, u64::from(*rtt), 1)),
                }
            }
            HostHealth {
                name,
                ip,
                uptime: (total > 0).then_some(up as f64 / total as f64),
                observed: total,
                changes: ev.iter().filter(|(_, k)| k != "new").count(),
                last_change: ev.last().map(|(ts, _)| *ts),
                latency: stats(s.iter().map(|x| x.1).collect(), last),
                series: buckets
                    .into_iter()
                    .map(|(b, sum, n)| (b, u32::try_from(sum / n).unwrap_or(u32::MAX)))
                    .collect(),
                status,
                id,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        a.uptime
            .unwrap_or(1.0)
            .total_cmp(&b.uptime.unwrap_or(1.0))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(Report {
        from,
        to: now,
        scans,
        hosts: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(v: &[(i64, &str)]) -> Vec<(i64, String)> {
        v.iter().map(|(t, k)| (*t, (*k).to_string())).collect()
    }

    #[test]
    fn uptime_from_transitions() {
        // No event: the current status held all along.
        assert_eq!(uptime(&[], true, 0, 100), (100, 100));
        assert_eq!(uptime(&[], false, 0, 100), (0, 100));
        // Up, down at 40, back at 70.
        let e = ev(&[(40, "offline"), (70, "online")]);
        assert_eq!(uptime(&e, true, 0, 100), (70, 100));
        // Appeared at 50: the window starts there (caller clips to first_seen).
        let e = ev(&[(50, "new")]);
        assert_eq!(uptime(&e, true, 50, 100), (50, 50));
        // Came back at 30 after being down since before the window.
        let e = ev(&[(30, "online")]);
        assert_eq!(uptime(&e, true, 0, 100), (70, 100));
    }

    #[test]
    fn latency_stats() {
        let l = stats(vec![300, 100, 200, 400], 400).unwrap();
        assert_eq!(
            (l.min, l.max, l.avg, l.last, l.samples),
            (100, 400, 250, 400, 4)
        );
        assert!(stats(vec![], 0).is_none());
    }
}
