//! Image update checks: what to check, and the stored results (schema v6).

use std::collections::HashMap;

use rusqlite::{Connection, params};
use serde::Serialize;

/// A check is reused for this long before the registry is asked again.
pub const CHECK_TTL: i64 = 6 * 3600;

/// One image reference running on one Docker host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host_key: String,
    pub image: String,
    pub repo_digests: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImageCheckDto {
    pub status: String,
    pub local_digest: Option<String>,
    pub remote_digest: Option<String>,
    pub error: Option<String>,
    pub checked: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub host_key: String,
    pub image: String,
    pub status: &'static str,
    pub local_digest: Option<String>,
    pub remote_digest: Option<String>,
    pub error: Option<String>,
}

/// Images in use (one per host and reference). Unless `force`, those checked less than
/// [`CHECK_TTL`] ago are skipped.
pub fn targets(c: &Connection, now: i64, force: bool) -> anyhow::Result<Vec<Target>> {
    let mut st = c.prepare(
        "SELECT DISTINCT COALESCE(json_extract(d.meta, '$.docker_host.key'), 'local'), d.image,
           COALESCE(json_extract(d.meta, '$.repo_digests'), '[]')
         FROM devices d
         LEFT JOIN image_checks k
           ON k.host_key = COALESCE(json_extract(d.meta, '$.docker_host.key'), 'local')
          AND k.image = d.image
         WHERE d.kind = 'container' AND d.image IS NOT NULL AND d.image != ''
           AND (?1 OR k.checked IS NULL OR k.checked < ?2)
         ORDER BY 1, 2",
    )?;
    let rows = st.query_map(params![force, now - CHECK_TTL], |r| {
        Ok(Target {
            host_key: r.get(0)?,
            image: r.get(1)?,
            repo_digests: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
        })
    })?;
    let mut out: Vec<Target> = Vec::new();
    for t in rows {
        let t = t?;
        // Two containers of the same image: one check.
        if !out
            .iter()
            .any(|o| o.host_key == t.host_key && o.image == t.image)
        {
            out.push(t);
        }
    }
    Ok(out)
}

pub fn save(c: &mut Connection, results: &[CheckResult], now: i64) -> anyhow::Result<()> {
    let tx = c.transaction()?;
    for r in results {
        tx.execute(
            "INSERT INTO image_checks (host_key, image, status, local_digest, remote_digest, error, checked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(host_key, image) DO UPDATE SET status = excluded.status,
               local_digest = excluded.local_digest, remote_digest = excluded.remote_digest,
               error = excluded.error, checked = excluded.checked",
            params![
                r.host_key,
                r.image,
                r.status,
                r.local_digest,
                r.remote_digest,
                r.error,
                now
            ],
        )?;
    }
    // Images no container uses any more.
    tx.execute(
        "DELETE FROM image_checks WHERE NOT EXISTS (
           SELECT 1 FROM devices d WHERE d.kind = 'container' AND d.image = image_checks.image
             AND COALESCE(json_extract(d.meta, '$.docker_host.key'), 'local') = image_checks.host_key)",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

/// Drops the check of one image (after an update: the next check runs at once).
pub fn forget(c: &Connection, host_key: &str, image: &str) -> anyhow::Result<()> {
    c.execute(
        "DELETE FROM image_checks WHERE host_key = ?1 AND image = ?2",
        params![host_key, image],
    )?;
    Ok(())
}

/// Stored checks by (host key, image).
pub fn load(c: &Connection) -> anyhow::Result<HashMap<(String, String), ImageCheckDto>> {
    let mut st = c.prepare(
        "SELECT host_key, image, status, local_digest, remote_digest, error, checked FROM image_checks",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
            ImageCheckDto {
                status: r.get(2)?,
                local_digest: r.get(3)?,
                remote_digest: r.get(4)?,
                error: r.get(5)?,
                checked: r.get(6)?,
            },
        ))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::schema::{configure, migrate};

    fn db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        configure(&c, false).unwrap();
        migrate(&mut c).unwrap();
        c.execute_batch(
            r#"INSERT INTO devices (id, kind, image, status, meta, first_seen, last_seen) VALUES
                 ('ctr:a', 'container', 'nginx:1', 'running', '{"repo_digests":["nginx@sha256:1"]}', 0, 0),
                 ('ctr:b', 'container', 'nginx:1', 'running', '{}', 0, 0),
                 ('ctr:h2/a', 'container', 'nginx:1', 'running', '{"docker_host":{"key":"h2"}}', 0, 0);"#,
        )
        .unwrap();
        c
    }

    fn result(host: &str, status: &'static str) -> CheckResult {
        CheckResult {
            host_key: host.into(),
            image: "nginx:1".into(),
            status,
            local_digest: None,
            remote_digest: Some("sha256:2".into()),
            error: None,
        }
    }

    #[test]
    fn one_target_per_host_and_image_then_cached() {
        let mut c = db();
        let t = targets(&c, 1000, false).unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].host_key, "h2");
        assert_eq!(t[1].host_key, "local");
        assert_eq!(t[1].repo_digests, ["nginx@sha256:1"]);
        save(
            &mut c,
            &[result("local", "available"), result("h2", "up_to_date")],
            1000,
        )
        .unwrap();
        assert!(targets(&c, 1000 + 60, false).unwrap().is_empty(), "cached");
        assert_eq!(targets(&c, 1000 + 60, true).unwrap().len(), 2, "forced");
        assert_eq!(
            targets(&c, 1000 + CHECK_TTL + 1, false).unwrap().len(),
            2,
            "expired"
        );
        let l = load(&c).unwrap();
        assert_eq!(l[&("local".into(), "nginx:1".into())].status, "available");
        // The image is gone from h2: its check is dropped at the next save.
        c.execute("DELETE FROM devices WHERE id = 'ctr:h2/a'", [])
            .unwrap();
        save(&mut c, &[], 2000).unwrap();
        assert_eq!(load(&c).unwrap().len(), 1);
    }
}
