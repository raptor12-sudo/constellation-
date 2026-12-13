//! Persists observation batches (see `crate::observe`). Retention and minimization: only
//! technical metadata needed for supervision and detection is stored, and only for a bounded time.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::json;

use super::ingest::event;
use crate::observe::{AnnounceObs, Batch, CertObs, Observation, WebObs};

/// Days of IP↔MAC bindings kept.
pub const ARP_RETENTION_DAYS: i64 = 7;
/// Days a certificate or web page not seen again is kept.
pub const SERVICE_RETENTION_DAYS: i64 = 30;

/// Device currently holding `ip` (online interface first). Observations about an IP that is not
/// in the inventory are dropped: probes only target known devices.
fn device_at(tx: &Transaction, ip: &str) -> rusqlite::Result<Option<String>> {
    tx.query_row(
        "SELECT device_id FROM interfaces WHERE ip = ?1
         ORDER BY (status = 'online') DESC, last_seen DESC LIMIT 1",
        [ip],
        |r| r.get(0),
    )
    .optional()
}

fn date(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{d:02}/{m:02}/{y}")
}

fn store_cert(tx: &Transaction, o: &CertObs, ts: i64) -> rusqlite::Result<bool> {
    let Some(dev) = device_at(tx, &o.ip.to_string())? else {
        return Ok(false);
    };
    let c = &o.cert;
    let prev: Option<String> = tx
        .query_row(
            "SELECT sha256 FROM tls_certs WHERE device_id = ?1 AND port = ?2",
            params![dev, o.port],
            |r| r.get(0),
        )
        .optional()?;
    if prev.as_deref().is_some_and(|p| p != c.sha256) {
        event(
            tx,
            &dev,
            ts,
            "cert_renewed",
            &format!(
                "Certificat changé sur le port {} (expire le {})",
                o.port,
                date(c.not_after)
            ),
            json!({ "port": o.port, "not_after": c.not_after }),
        )?;
    }
    tx.execute(
        "INSERT INTO tls_certs (device_id, port, subject, subject_org, issuer, issuer_org, san,
           not_before, not_after, self_signed, sha256, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
         ON CONFLICT(device_id, port) DO UPDATE SET subject = excluded.subject,
           subject_org = excluded.subject_org, issuer = excluded.issuer, issuer_org = excluded.issuer_org,
           san = excluded.san, not_before = excluded.not_before, not_after = excluded.not_after,
           self_signed = excluded.self_signed,
           first_seen = CASE WHEN tls_certs.sha256 = excluded.sha256 THEN tls_certs.first_seen ELSE excluded.first_seen END,
           sha256 = excluded.sha256, last_seen = excluded.last_seen",
        params![
            dev,
            o.port,
            c.subject_cn,
            c.subject_o,
            c.issuer_cn,
            c.issuer_o,
            serde_json::to_string(&c.san).unwrap_or_else(|_| "[]".into()),
            c.not_before,
            c.not_after,
            c.self_signed,
            c.sha256,
            ts
        ],
    )?;
    Ok(true)
}

fn store_web(tx: &Transaction, o: &WebObs, ts: i64) -> rusqlite::Result<bool> {
    let Some(dev) = device_at(tx, &o.ip.to_string())? else {
        return Ok(false);
    };
    tx.execute(
        "INSERT INTO web_services (device_id, port, tls, status, title, server, favicon_mmh3, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
         ON CONFLICT(device_id, port) DO UPDATE SET tls = excluded.tls, status = excluded.status,
           title = excluded.title, server = excluded.server, favicon_mmh3 = excluded.favicon_mmh3,
           last_seen = excluded.last_seen",
        params![
            dev,
            o.port,
            o.tls,
            o.status,
            o.title,
            o.server,
            o.favicon_mmh3,
            ts
        ],
    )?;
    Ok(true)
}

fn store_announce(tx: &Transaction, o: &AnnounceObs, ts: i64) -> rusqlite::Result<bool> {
    let Some(dev) = device_at(tx, &o.ip.to_string())? else {
        return Ok(false);
    };
    tx.execute(
        "INSERT INTO announcements (device_id, proto, service, instance, data, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
         ON CONFLICT(device_id, proto, service, instance) DO UPDATE SET data = excluded.data,
           last_seen = excluded.last_seen",
        params![
            dev,
            o.proto.as_str(),
            o.service,
            o.instance,
            serde_json::to_string(&o.fields).unwrap_or_else(|_| "{}".into()),
            ts
        ],
    )?;
    Ok(true)
}

/// Stores a batch. A binding not seen for more than `episode_gap` seconds starts a new episode
/// (its `first_seen` restarts), so a MAC coming back weeks later is not mistaken for a MAC that
/// answered at the same time as another one. Returns the number of observations stored.
pub fn record(conn: &mut Connection, batch: &Batch, episode_gap: i64) -> anyhow::Result<usize> {
    let tx = conn.transaction()?;
    let mut n = 0;
    let mut announced = false;
    {
        let mut arp = tx.prepare(
            "INSERT INTO arp_observations (ip, mac, source, collector, first_seen, last_seen, hits)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, 1)
             ON CONFLICT(ip, mac) DO UPDATE SET
               first_seen = CASE WHEN arp_observations.last_seen < excluded.last_seen - ?6
                                 THEN excluded.first_seen ELSE arp_observations.first_seen END,
               last_seen = MAX(arp_observations.last_seen, excluded.last_seen),
               source = excluded.source,
               collector = excluded.collector,
               hits = arp_observations.hits + 1",
        )?;
        for o in &batch.items {
            match o {
                Observation::ArpBinding { ip, mac, source } => {
                    arp.execute(params![
                        ip.to_string(),
                        mac,
                        source.as_str(),
                        batch.collector,
                        batch.ts,
                        episode_gap
                    ])?;
                    n += 1;
                }
                Observation::TlsCert(c) => n += usize::from(store_cert(&tx, c, batch.ts)?),
                Observation::WebPage(w) => n += usize::from(store_web(&tx, w, batch.ts)?),
                Observation::Announcement(a) => {
                    let stored = store_announce(&tx, a, batch.ts)?;
                    announced |= stored;
                    n += usize::from(stored);
                }
            }
        }
    }
    tx.execute(
        "DELETE FROM arp_observations WHERE last_seen < ?1",
        [batch.ts - ARP_RETENTION_DAYS * 86_400],
    )?;
    let cutoff = batch.ts - SERVICE_RETENTION_DAYS * 86_400;
    tx.execute("DELETE FROM tls_certs WHERE last_seen < ?1", [cutoff])?;
    tx.execute("DELETE FROM web_services WHERE last_seen < ?1", [cutoff])?;
    let expired = tx.execute("DELETE FROM announcements WHERE last_seen < ?1", [cutoff])?;
    if announced || expired > 0 {
        // Announcements feed the category and the display name.
        super::ingest::refresh_derived(&tx)?;
    }
    tx.commit()?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        observe::ArpSource,
        store::schema::{configure, migrate},
    };

    fn db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        configure(&c, false).unwrap();
        migrate(&mut c).unwrap();
        c
    }

    fn bind(ip: &str, mac: &str) -> Observation {
        Observation::ArpBinding {
            ip: ip.parse().unwrap(),
            mac: mac.into(),
            source: ArpSource::Sweep,
        }
    }

    fn row(c: &Connection, mac: &str) -> (i64, i64, i64) {
        c.query_row(
            "SELECT first_seen, last_seen, hits FROM arp_observations WHERE mac = ?1",
            [mac],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    }

    #[test]
    fn episodes_restart_after_a_gap_and_old_rows_expire() {
        let mut c = db();
        let m = "aa:aa:aa:aa:aa:aa";
        record(&mut c, &Batch::local(1000, vec![bind("10.0.0.5", m)]), 900).unwrap();
        record(&mut c, &Batch::local(1300, vec![bind("10.0.0.5", m)]), 900).unwrap();
        assert_eq!(row(&c, m), (1000, 1300, 2));
        // Back after more than the gap: a new episode.
        record(&mut c, &Batch::local(5000, vec![bind("10.0.0.5", m)]), 900).unwrap();
        assert_eq!(row(&c, m), (5000, 5000, 3));
        // A week later another batch purges it.
        let later = 5000 + ARP_RETENTION_DAYS * 86_400 + 1;
        record(
            &mut c,
            &Batch::local(later, vec![bind("10.0.0.6", "bb:bb:bb:bb:bb:bb")]),
            900,
        )
        .unwrap();
        let left: i64 = c
            .query_row("SELECT COUNT(*) FROM arp_observations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 1);
    }

    fn cert(sha: &str, not_after: i64) -> Observation {
        Observation::TlsCert(CertObs {
            ip: "10.0.0.10".parse().unwrap(),
            port: 5001,
            cert: crate::scan::x509::CertInfo {
                subject_cn: Some("nas.home.lan".into()),
                subject_o: None,
                issuer_cn: Some("nas.home.lan".into()),
                issuer_o: None,
                san: vec!["nas.home.lan".into()],
                not_before: 0,
                not_after,
                self_signed: true,
                sha256: sha.into(),
            },
        })
    }

    #[test]
    fn certs_and_pages_attach_to_known_devices_only() {
        let mut c = db();
        c.execute_batch(
            "INSERT INTO networks (id, kind, last_seen) VALUES ('subnet:x', 'subnet', 0);
             INSERT INTO devices (id, kind, status, first_seen, last_seen) VALUES ('nas', 'host', 'online', 0, 0);
             INSERT INTO interfaces (device_id, network_id, ip, status, last_seen)
               VALUES ('nas', 'subnet:x', '10.0.0.10', 'online', 0);",
        )
        .unwrap();
        let page = |ip: &str| {
            Observation::WebPage(WebObs {
                ip: ip.parse().unwrap(),
                port: 5001,
                tls: true,
                status: 200,
                title: Some("nas - Synology DiskStation".into()),
                server: None,
                favicon_mmh3: Some(42),
            })
        };
        let n = record(
            &mut c,
            &Batch::local(
                1000,
                vec![cert("aa", 5000), page("10.0.0.10"), page("10.0.0.99")],
            ),
            900,
        )
        .unwrap();
        assert_eq!(n, 2, "the unknown IP is dropped");
        let d = crate::store::query::get_device(&c, "nas").unwrap().unwrap();
        assert_eq!(d.services.len(), 1);
        assert_eq!(
            d.services[0].title.as_deref(),
            Some("nas - Synology DiskStation")
        );
        assert_eq!(d.services[0].cert.as_ref().unwrap().not_after, 5000);
        // Same certificate again: no event. A new one: "cert_renewed".
        record(&mut c, &Batch::local(1100, vec![cert("aa", 5000)]), 900).unwrap();
        record(&mut c, &Batch::local(1200, vec![cert("bb", 9000)]), 900).unwrap();
        let kinds: Vec<String> = c
            .prepare("SELECT kind FROM device_events WHERE device_id = 'nas'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(kinds, ["cert_renewed"]);
        // Not seen for a month: dropped.
        let later = 1200 + SERVICE_RETENTION_DAYS * 86_400 + 1;
        record(&mut c, &Batch::local(later, vec![]), 900).unwrap();
        let d = crate::store::query::get_device(&c, "nas").unwrap().unwrap();
        assert!(d.services.is_empty());
    }

    #[test]
    fn civil_dates() {
        assert_eq!(date(0), "01/01/1970");
        assert_eq!(date(1_798_675_200), "31/12/2026");
        assert_eq!(date(951_782_400), "29/02/2000");
    }

    #[test]
    fn announcements_name_and_classify_unnamed_hosts() {
        use crate::observe::{AnnounceObs, AnnounceProto};
        let mut c = db();
        c.execute_batch(
            "INSERT INTO networks (id, kind, last_seen) VALUES ('subnet:x', 'subnet', 0);
             INSERT INTO devices (id, kind, status, first_seen, last_seen) VALUES ('p', 'host', 'online', 0, 0);
             INSERT INTO interfaces (device_id, network_id, ip, status, last_seen)
               VALUES ('p', 'subnet:x', '10.0.0.20', 'online', 0);",
        )
        .unwrap();
        let ipp = Observation::Announcement(AnnounceObs {
            ip: "10.0.0.20".parse().unwrap(),
            proto: AnnounceProto::Mdns,
            service: "_ipp._tcp".into(),
            instance: "Brother HL-L2350DW series".into(),
            fields: [("port".to_string(), "631".to_string())].into(),
        });
        let n = record(&mut c, &Batch::local(1000, vec![ipp]), 900).unwrap();
        assert_eq!(n, 1);
        let d = crate::store::query::get_device(&c, "p").unwrap().unwrap();
        assert_eq!(d.name.as_deref(), Some("Brother HL-L2350DW series"));
        assert_eq!(d.category.as_deref(), Some("printer"));
        assert_eq!(d.announcements.len(), 1);
        assert_eq!(d.announcements[0].fields["port"], "631");
        // A host name from DNS still wins over the announced name.
        c.execute(
            "UPDATE devices SET hostname = 'brw001.home.lan' WHERE id = 'p'",
            [],
        )
        .unwrap();
        let later = 1000 + SERVICE_RETENTION_DAYS * 86_400 + 1;
        record(&mut c, &Batch::local(later, vec![]), 900).unwrap();
        let d = crate::store::query::get_device(&c, "p").unwrap().unwrap();
        assert!(d.announcements.is_empty(), "expired");
        assert_eq!(d.name.as_deref(), Some("brw001"));
        assert_eq!(d.category.as_deref(), Some("unknown"));
    }
}
