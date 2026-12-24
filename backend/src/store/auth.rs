//! Password, sessions and learned host names, kept in the `settings` table under their own keys.
//!
//! `constellation reset-password` writes here from another process: every read-modify-write runs in
//! an immediate transaction, otherwise a session it has just closed could be written back.

use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

use super::query::{del_kv, get_kv, set_kv};

const PASSWORD: &str = "auth_password";
const SESSIONS: &str = "auth_sessions";
const HOSTS: &str = "auth_hosts";

/// The last activity of a session is written at most this often.
const TOUCH_EVERY: i64 = 300;
const MAX_SESSIONS: usize = 50;
const MAX_HOSTS: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Password {
    /// argon2, PHC format.
    pub hash: String,
    /// Hash of the environment's password last imported: a different one is imported again.
    pub imported: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    /// Public identifier, to list and close sessions.
    pub id: String,
    /// SHA-256 of the cookie value, which is never stored.
    pub hash: String,
    pub created: i64,
    pub last_seen: i64,
    pub expires: i64,
    pub ip: String,
    pub agent: String,
}

fn write(c: &mut Connection) -> rusqlite::Result<Transaction<'_>> {
    c.transaction_with_behavior(TransactionBehavior::Immediate)
}

pub fn password(c: &Connection) -> anyhow::Result<Option<Password>> {
    get_kv(c, PASSWORD)
}

/// Replaces the password and closes every session.
pub fn set_password(c: &mut Connection, p: &Password) -> anyhow::Result<()> {
    let tx = write(c)?;
    set_kv(&tx, PASSWORD, p)?;
    del_kv(&tx, SESSIONS)?;
    tx.commit()?;
    Ok(())
}

/// Sets a new hash if the current one is still `expected` (`None`: no password yet) and closes
/// every session. Returns `false` when someone else changed it first.
pub fn replace_password(
    c: &mut Connection,
    expected: Option<&str>,
    hash: String,
) -> anyhow::Result<bool> {
    let tx = write(c)?;
    let current = password(&tx)?;
    if current.as_ref().map(|p| p.hash.as_str()) != expected {
        return Ok(false);
    }
    let imported = current.and_then(|p| p.imported);
    set_kv(&tx, PASSWORD, &Password { hash, imported })?;
    del_kv(&tx, SESSIONS)?;
    tx.commit()?;
    Ok(true)
}

/// Sessions still valid, most recent activity first.
pub fn sessions(c: &Connection, now: i64) -> anyhow::Result<Vec<Session>> {
    let mut all: Vec<Session> = get_kv(c, SESSIONS)?.unwrap_or_default();
    all.retain(|s| s.expires > now);
    all.sort_by_key(|s| std::cmp::Reverse(s.last_seen));
    Ok(all)
}

/// Adds a session, provided the password checked at sign-in is still the current one.
pub fn add_session(
    c: &mut Connection,
    session: Session,
    password_hash: &str,
) -> anyhow::Result<bool> {
    let tx = write(c)?;
    if password(&tx)?.is_none_or(|p| p.hash != password_hash) {
        return Ok(false);
    }
    let mut all = sessions(&tx, session.created)?;
    all.insert(0, session);
    all.truncate(MAX_SESSIONS);
    set_kv(&tx, SESSIONS, &all)?;
    tx.commit()?;
    Ok(true)
}

/// The first of `hashes` that is an open session; records its activity.
pub fn check_session(
    c: &mut Connection,
    hashes: &[String],
    now: i64,
) -> anyhow::Result<Option<String>> {
    let Some(found) = sessions(c, now)?
        .into_iter()
        .find(|s| hashes.contains(&s.hash))
    else {
        return Ok(None);
    };
    if now - found.last_seen >= TOUCH_EVERY {
        let tx = write(c)?;
        let mut all = sessions(&tx, now)?;
        let Some(s) = all.iter_mut().find(|s| s.hash == found.hash) else {
            return Ok(None);
        };
        s.last_seen = now;
        set_kv(&tx, SESSIONS, &all)?;
        tx.commit()?;
    }
    Ok(Some(found.hash))
}

/// Closes the sessions matching `which`; returns how many there were.
pub fn close_sessions(
    c: &mut Connection,
    now: i64,
    which: impl Fn(&Session) -> bool,
) -> anyhow::Result<usize> {
    let tx = write(c)?;
    let mut all = sessions(&tx, now)?;
    let before = all.len();
    all.retain(|s| !which(s));
    set_kv(&tx, SESSIONS, &all)?;
    tx.commit()?;
    Ok(before - all.len())
}

/// Host names learned from a successful sign-in, oldest first.
pub fn hosts(c: &Connection) -> anyhow::Result<Vec<String>> {
    Ok(get_kv(c, HOSTS)?.unwrap_or_default())
}

pub fn add_host(c: &mut Connection, host: String) -> anyhow::Result<()> {
    let tx = write(c)?;
    let mut all = hosts(&tx)?;
    if !all.contains(&host) {
        all.push(host);
        let extra = all.len().saturating_sub(MAX_HOSTS);
        all.drain(..extra);
        set_kv(&tx, HOSTS, &all)?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn session(hash: &str, now: i64, ttl: i64) -> Session {
        Session {
            id: format!("id-{hash}"),
            hash: hash.into(),
            created: now,
            last_seen: now,
            expires: now + ttl,
            ip: "10.0.0.2".into(),
            agent: "test".into(),
        }
    }

    #[test]
    fn sessions_expire_and_close() {
        let store = Store::open_in_memory().unwrap();
        store
            .with(|c| {
                assert!(replace_password(c, None, "h1".into())?);
                assert!(add_session(c, session("a", 0, 86_400), "h1")?);
                assert!(add_session(c, session("b", 0, 30 * 86_400), "h1")?);
                let a = ["a".to_string()];
                assert_eq!(check_session(c, &a, 86_399)?.as_deref(), Some("a"));
                assert_eq!(check_session(c, &a, 86_400)?, None);
                assert_eq!(sessions(c, 86_400)?.len(), 1);
                assert_eq!(close_sessions(c, 86_400, |s| s.id == "id-b")?, 1);
                assert_eq!(check_session(c, &["b".into()], 86_400)?, None);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_new_password_closes_sessions_and_refuses_stale_sign_ins() {
        let store = Store::open_in_memory().unwrap();
        store
            .with(|c| {
                assert!(replace_password(c, None, "h1".into())?);
                assert!(!replace_password(c, None, "h2".into())?, "already set");
                assert!(add_session(c, session("a", 0, 100), "h1")?);
                assert!(replace_password(c, Some("h1"), "h2".into())?);
                assert!(sessions(c, 1)?.is_empty());
                assert!(!add_session(c, session("b", 1, 100), "h1")?);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn learned_hosts_are_bounded() {
        let store = Store::open_in_memory().unwrap();
        store
            .with(|c| {
                for i in 0..MAX_HOSTS + 2 {
                    add_host(c, format!("h{i}.example"))?;
                    add_host(c, format!("h{i}.example"))?;
                }
                let all = hosts(c)?;
                assert_eq!(all.len(), MAX_HOSTS);
                assert_eq!(all[0], "h2.example");
                Ok(())
            })
            .unwrap();
    }
}
