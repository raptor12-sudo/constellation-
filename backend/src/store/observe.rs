//! Persists observation batches (see `crate::observe`). Retention and minimization: only
//! technical metadata needed for supervision and detection is stored, and only for a bounded time.

use rusqlite::{Connection, params};

use crate::observe::{Batch, Observation};

/// Days of IP↔MAC bindings kept.
pub const ARP_RETENTION_DAYS: i64 = 7;

/// Stores a batch. A binding not seen for more than `episode_gap` seconds starts a new episode
/// (its `first_seen` restarts), so a MAC coming back weeks later is not mistaken for a MAC that
/// answered at the same time as another one. Returns the number of observations stored.
pub fn record(conn: &mut Connection, batch: &Batch, episode_gap: i64) -> anyhow::Result<usize> {
    let tx = conn.transaction()?;
    let mut n = 0;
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
            }
        }
    }
    tx.execute(
        "DELETE FROM arp_observations WHERE last_seen < ?1",
        [batch.ts - ARP_RETENTION_DAYS * 86_400],
    )?;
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
}
