//! SQLite persistence. Only `ingest` writes scan results.
//!
//! A single connection behind a mutex, used from `spawn_blocking`: the write volume is tiny
//! and this keeps memory low (no pool).

pub mod alerts;
pub mod auth;
pub mod images;
pub mod ingest;
pub mod monitor;
pub mod observe;
pub mod query;
pub mod schema;

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Context;
use rusqlite::Connection;

use crate::{
    error::AppResult,
    events::{BusEvent, EventBus},
};

/// Civil date (year, month, day) of a Unix timestamp, UTC (Howard Hinnant's algorithm).
pub fn civil(ts: i64) -> (i64, i64, i64) {
    let z = ts.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `YYYY-MM-DD` of a Unix timestamp, UTC.
pub fn iso_date(ts: i64) -> String {
    let (y, m, d) = civil(ts);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("cannot create {}", dir.display()))?;
        }
        let mut conn = Connection::open(path)
            .with_context(|| format!("cannot open database {}", path.display()))?;
        schema::configure(&conn, true)?;
        schema::migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> anyhow::Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        schema::configure(&conn, false)?;
        schema::migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Runs `f` on the connection in the blocking thread pool.
    pub async fn call<F, R>(&self, f: F) -> AppResult<R>
    where
        F: FnOnce(&mut Connection) -> anyhow::Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let conn = self.conn.clone();
        let r = tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| anyhow::anyhow!("database mutex poisoned"))?;
            f(&mut guard)
        })
        .await??;
        Ok(r)
    }

    /// Synchronous access, for startup code and tests.
    pub fn with<R>(
        &self,
        f: impl FnOnce(&mut Connection) -> anyhow::Result<R>,
    ) -> anyhow::Result<R> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("database mutex poisoned"))?;
        f(&mut guard)
    }

    /// Writes a journal line, mirrors it to tracing and publishes it on the bus.
    pub async fn log(&self, bus: &EventBus, level: &str, source: &str, message: impl Into<String>) {
        let message = message.into();
        match level {
            "error" => tracing::error!(source, "{message}"),
            "warn" => tracing::warn!(source, "{message}"),
            _ => tracing::info!(source, "{message}"),
        }
        let (level, source) = (level.to_string(), source.to_string());
        match self
            .call(move |c| query::insert_log(c, now(), &level, &source, &message))
            .await
        {
            Ok(line) => bus.publish(BusEvent::Log(line)),
            Err(e) => tracing::error!("cannot write journal: {e}"),
        }
    }

    /// Flushes the WAL into the main database file (called on shutdown).
    pub fn checkpoint(&self) {
        let r = self.with(|c| {
            c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            Ok(())
        });
        if let Err(e) = r {
            tracing::warn!("WAL checkpoint failed: {e}");
        }
    }
}
