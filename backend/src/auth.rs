//! Password, brute-force limiting, and the checks on where a request comes from.
//!
//! The password and the sessions live in the database (`store::auth`); this holds the rest.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier},
};
use axum::http::{HeaderMap, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use crate::{
    config::Config,
    store::{Store, auth as db},
};

pub const MAX_FAILURES: u32 = 5;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);
pub const LOCKOUT: Duration = Duration::from_secs(60);
pub const FAILURE_DELAY: Duration = Duration::from_millis(500);

/// Lifetime of a session opened with "stay signed in".
pub const REMEMBER_TTL: i64 = 30 * 86_400;
const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_BYTES: usize = 1024;

/// No I, O, 0 or 1: the setup code is copied by hand. 32 symbols, so `byte % 32` is unbiased.
const CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub struct Auth {
    /// Demo without a password: nothing to protect.
    open: bool,
    pub username: String,
    pub ttl: i64,
    /// Proves access to the service's log when no password exists yet.
    setup_code: Option<String>,
    /// One password check at a time: argon2 needs 19 MiB, and parallel guesses must not slip
    /// under the failure limit.
    pub gate: tokio::sync::Mutex<()>,
    /// Changes when sessions are closed, so that open streams check theirs.
    pub closed: watch::Sender<()>,
    limiter: Mutex<HashMap<IpAddr, Attempts>>,
}

#[derive(Debug, Clone, Copy)]
struct Attempts {
    window_start: Instant,
    failures: u32,
    blocked_until: Option<Instant>,
}

impl Auth {
    /// Imports the environment's password when it is new, then reads the state of the database.
    pub fn from_config(cfg: &Config, store: &Store) -> anyhow::Result<Self> {
        import_password(cfg, store)?;
        let open = !cfg.auth_enabled();
        let missing = !open && store.with(|c| db::password(c))?.is_none();
        Ok(Self {
            open,
            username: cfg.auth_username.clone(),
            ttl: cfg.auth_ttl_seconds as i64,
            setup_code: missing.then(new_setup_code),
            gate: tokio::sync::Mutex::new(()),
            closed: watch::Sender::new(()),
            limiter: Mutex::new(HashMap::new()),
        })
    }

    pub fn enabled(&self) -> bool {
        !self.open
    }

    pub fn setup_code(&self) -> Option<&str> {
        self.setup_code.as_deref()
    }

    /// Accepts the code whatever its case and separators.
    pub fn check_setup_code(&self, given: &str) -> bool {
        self.setup_code
            .as_deref()
            .is_some_and(|code| same(&plain_code(given), &plain_code(code)))
    }

    /// Checks the credentials; the password is always verified, so timing tells nothing about the
    /// user name. Slow: runs in the blocking pool.
    pub async fn check_credentials(&self, username: &str, password: String, hash: String) -> bool {
        let user_ok = same(username, &self.username);
        verify(password, hash).await && user_ok
    }

    /// Returns `true` if this IP is currently locked out.
    pub fn is_blocked(&self, ip: IpAddr, now: Instant) -> bool {
        let Ok(map) = self.limiter.lock() else {
            return false;
        };
        map.get(&ip)
            .and_then(|a| a.blocked_until)
            .is_some_and(|t| now < t)
    }

    /// Records a failed login; returns `true` if the IP just got locked out.
    pub fn record_failure(&self, ip: IpAddr, now: Instant) -> bool {
        let Ok(mut map) = self.limiter.lock() else {
            return false;
        };
        // Opportunistic cleanup keeps the map small.
        map.retain(|_, a| {
            now.duration_since(a.window_start) < FAILURE_WINDOW
                || a.blocked_until.is_some_and(|t| now < t)
        });
        let a = map.entry(ip).or_insert(Attempts {
            window_start: now,
            failures: 0,
            blocked_until: None,
        });
        if now.duration_since(a.window_start) >= FAILURE_WINDOW {
            *a = Attempts {
                window_start: now,
                failures: 0,
                blocked_until: None,
            };
        }
        a.failures += 1;
        if a.failures >= MAX_FAILURES {
            a.blocked_until = Some(now + LOCKOUT);
            return true;
        }
        false
    }

    pub fn record_success(&self, ip: IpAddr) {
        if let Ok(mut map) = self.limiter.lock() {
            map.remove(&ip);
        }
    }
}

/// Constant-time comparison that does not leak the lengths either.
fn same(a: &str, b: &str) -> bool {
    Sha256::digest(a.as_bytes())
        .ct_eq(&Sha256::digest(b.as_bytes()))
        .into()
}

fn verify_now(password: &str, hash: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), hash)
        .is_ok()
}

fn hash_now(password: &str) -> anyhow::Result<String> {
    Ok(Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("cannot hash the password: {e}"))?
        .to_string())
}

pub async fn verify(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || verify_now(&password, &hash))
        .await
        .unwrap_or(false)
}

pub async fn hash(password: String) -> anyhow::Result<String> {
    tokio::task::spawn_blocking(move || hash_now(&password)).await?
}

/// Rule for a password chosen in Constellation; the message is shown to the user.
pub fn check_new_password(password: &str) -> Result<(), &'static str> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err("Le mot de passe doit contenir au moins 12 caractères.");
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err("Le mot de passe est trop long.");
    }
    Ok(())
}

/// The database holds the password. The environment's is imported the first time, and again
/// whenever its value changes.
fn import_password(cfg: &Config, store: &Store) -> anyhow::Result<()> {
    if let Some(h) = &cfg.auth_password_hash {
        argon2::password_hash::phc::PasswordHash::new(h)
            .map_err(|e| anyhow::anyhow!("invalid AUTH_PASSWORD_HASH: {e}"))?;
    }
    let known = store.with(|c| db::password(c))?.and_then(|p| p.imported);
    let hash = match (&cfg.auth_password_hash, &cfg.auth_password) {
        (Some(h), _) if known.as_ref() != Some(h) => h.clone(),
        (None, Some(p)) if !known.is_some_and(|k| verify_now(p, &k)) => hash_now(p)?,
        _ => return Ok(()),
    };
    let password = db::Password {
        imported: Some(hash.clone()),
        hash,
    };
    store.with(|c| db::set_password(c, &password))
}

/// `constellation reset-password`: a running service sees the change at the next request.
pub fn reset_password(store: &Store, password: &str) -> anyhow::Result<()> {
    check_new_password(password).map_err(|m| anyhow::anyhow!(m))?;
    let hash = hash_now(password)?;
    store.with(|c| {
        let imported = db::password(c)?.and_then(|p| p.imported);
        db::set_password(c, &db::Password { hash, imported })
    })
}

/// 256 random bits for a cookie.
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes[..]);
    B64.encode(bytes)
}

/// What is stored of a cookie. The token is random: a fast hash is enough.
pub fn token_hash(token: &str) -> String {
    B64.encode(Sha256::digest(token.as_bytes()))
}

fn new_setup_code() -> String {
    let mut bytes = [0u8; 12];
    rand::fill(&mut bytes[..]);
    let code: Vec<char> = bytes
        .iter()
        .map(|b| char::from(CODE_ALPHABET[usize::from(b % 32)]))
        .collect();
    code.chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

fn plain_code(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// `false` when the browser says that another site sent the request. Clients that are not
/// browsers send neither header, and need the cookie anyway. `X-Forwarded-Host` is for proxies
/// that replace `Host`: a page of another site cannot add it without a permission never given.
pub fn same_origin(headers: &HeaderMap) -> bool {
    let get = |name| headers.get(name).map(|v| v.to_str().unwrap_or("?"));
    if let Some(site) = get(header::HeaderName::from_static("sec-fetch-site")) {
        return matches!(site, "same-origin" | "none");
    }
    let Some(origin) = get(header::ORIGIN) else {
        return true;
    };
    let Some((_, authority)) = origin.split_once("://") else {
        return false;
    };
    let forwarded = header::HeaderName::from_static("x-forwarded-host");
    [header::HOST, forwarded]
        .into_iter()
        .filter_map(get)
        .any(|h| h.eq_ignore_ascii_case(authority))
}

/// Host name of the request, lower case, without the port. `Some("")` when it is not valid.
pub fn host_name(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::HOST)?.to_str().unwrap_or("");
    let name = match raw.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => raw.split(':').next().unwrap_or(""),
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let valid = name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b));
    Some(if valid { name } else { String::new() })
}

/// Names a public web site cannot take: with any other one, a page could point its own domain at
/// this machine (DNS rebinding) and talk to it as the same origin.
pub fn is_local_name(name: &str) -> bool {
    const SUFFIXES: &[&str] = &[".local", ".lan", ".home.arpa", ".internal", ".localhost"];
    if name.is_empty() {
        return false;
    }
    name.parse::<IpAddr>().is_ok()
        || !name.contains('.')
        || SUFFIXES.iter().any(|s| name.ends_with(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(vars: &[(&str, &str)], store: &Store) -> Auth {
        Auth::from_config(&cfg(vars), store).unwrap()
    }

    fn cfg(vars: &[(&str, &str)]) -> Config {
        Config::from_lookup(|k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        })
        .unwrap()
    }

    fn current(store: &Store) -> String {
        store.with(|c| db::password(c)).unwrap().unwrap().hash
    }

    fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
        list.iter()
            .map(|(k, v)| (header::HeaderName::from_static(k), v.parse().unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn credentials() {
        let store = Store::open_in_memory().unwrap();
        let a = auth(&[("AUTH_PASSWORD", "s3cret")], &store);
        let h = current(&store);
        assert!(a.enabled() && a.setup_code().is_none());
        let check = |u: &'static str, p: &str| a.check_credentials(u, p.into(), h.clone());
        assert!(check("admin", "s3cret").await);
        assert!(!check("admin", "s3cre").await);
        assert!(!check("root", "s3cret").await);
    }

    #[test]
    fn environment_password_is_imported_once_per_value() {
        let store = Store::open_in_memory().unwrap();
        auth(&[("AUTH_PASSWORD", "from-env")], &store);
        assert!(verify_now("from-env", &current(&store)));
        // Changed in the interface or with reset-password: a restart keeps it.
        reset_password(&store, "chosen-by-hand").unwrap();
        auth(&[("AUTH_PASSWORD", "from-env")], &store);
        assert!(verify_now("chosen-by-hand", &current(&store)));
        auth(&[], &store);
        assert!(verify_now("chosen-by-hand", &current(&store)));
        // A new value in the environment wins again.
        auth(&[("AUTH_PASSWORD", "other-env")], &store);
        assert!(verify_now("other-env", &current(&store)));
        let hash = hash_now("as-a-hash").unwrap();
        auth(&[("AUTH_PASSWORD_HASH", &hash)], &store);
        assert!(verify_now("as-a-hash", &current(&store)));
    }

    #[test]
    fn setup_code_only_without_password() {
        let store = Store::open_in_memory().unwrap();
        let a = auth(&[], &store);
        let code = a.setup_code().unwrap().to_string();
        assert_eq!(code.len(), 14);
        assert!(a.check_setup_code(&code.to_lowercase().replace('-', " ")));
        assert!(!a.check_setup_code(&code[1..]));
        assert!(!a.check_setup_code(""));
        assert!(!auth(&[("DEMO", "true")], &store).enabled());
        reset_password(&store, "chosen-by-hand").unwrap();
        assert!(!auth(&[], &store).check_setup_code(""));
    }

    #[test]
    fn new_password_rule() {
        assert!(check_new_password("onze-lettre").is_err());
        assert!(check_new_password("éééééééééééé").is_ok());
        assert!(check_new_password(&"x".repeat(1025)).is_err());
    }

    #[test]
    fn origin() {
        assert!(same_origin(&headers(&[("host", "pi:8080")])));
        assert!(same_origin(&headers(&[
            ("host", "pi:8080"),
            ("origin", "http://pi:8080")
        ])));
        for origin in ["http://evil.example", "http://pi:3000", "null"] {
            let h = headers(&[("host", "pi:8080"), ("origin", origin)]);
            assert!(!same_origin(&h), "{origin}");
        }
        assert!(same_origin(&headers(&[
            ("host", "127.0.0.1:8080"),
            ("x-forwarded-host", "net.lan"),
            ("origin", "http://net.lan")
        ])));
        for (site, ok) in [
            ("same-origin", true),
            ("same-site", false),
            ("cross-site", false),
        ] {
            assert_eq!(same_origin(&headers(&[("sec-fetch-site", site)])), ok);
        }
    }

    #[test]
    fn host_names() {
        let name = |h: &str| host_name(&headers(&[("host", h)])).unwrap();
        assert_eq!(name("Pi.Local:8080"), "pi.local");
        assert_eq!(name("[fe80::1]:8080"), "fe80::1");
        assert_eq!(name("a/b"), "");
        for ok in [
            "192.168.1.26",
            "::1",
            "localhost",
            "pi",
            "pi.local",
            "nas.home.arpa",
        ] {
            assert!(is_local_name(ok), "{ok}");
        }
        for no in ["evil.example", "192.168.1.26.nip.io", "local.evil.com", ""] {
            assert!(!is_local_name(no), "{no}");
        }
    }

    fn limiter() -> Auth {
        auth(&[("DEMO", "true")], &Store::open_in_memory().unwrap())
    }

    #[test]
    fn rate_limit() {
        let a = limiter();
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let t0 = Instant::now();
        for i in 0..4 {
            assert!(!a.record_failure(ip, t0 + Duration::from_secs(i)));
        }
        assert!(!a.is_blocked(ip, t0));
        assert!(a.record_failure(ip, t0 + Duration::from_secs(5)));
        assert!(a.is_blocked(ip, t0 + Duration::from_secs(30)));
        assert!(!a.is_blocked(ip, t0 + Duration::from_secs(66)));
        // Another IP is unaffected.
        assert!(!a.is_blocked("10.0.0.8".parse().unwrap(), t0 + Duration::from_secs(10)));
    }

    #[test]
    fn failures_outside_window_reset() {
        let a = limiter();
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let t0 = Instant::now();
        for i in 0..4 {
            a.record_failure(ip, t0 + Duration::from_secs(i));
        }
        assert!(!a.record_failure(ip, t0 + Duration::from_secs(61)));
    }
}
