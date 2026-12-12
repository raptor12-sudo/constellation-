//! Optional password authentication: HMAC-signed tokens and brute-force limiting.
//!
//! Token = base64url(json{u,exp}) "." base64url(HMAC-SHA256(secret, payload)).

use std::{
    collections::HashMap,
    net::IpAddr,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::Context;
use argon2::{Argon2, password_hash::PasswordVerifier};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::Config;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_FAILURES: u32 = 5;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);
pub const LOCKOUT: Duration = Duration::from_secs(60);
pub const FAILURE_DELAY: Duration = Duration::from_millis(500);

#[derive(Serialize, Deserialize)]
struct Claims {
    u: String,
    exp: i64,
}

enum Password {
    Plain(String),
    Argon2(String),
}

pub struct Auth {
    password: Option<Password>,
    username: String,
    secret: Vec<u8>,
    ttl: i64,
    limiter: Mutex<HashMap<IpAddr, Attempts>>,
}

#[derive(Debug, Clone, Copy)]
struct Attempts {
    window_start: Instant,
    failures: u32,
    blocked_until: Option<Instant>,
}

impl Auth {
    /// Builds the authenticator. Loads or creates the persistent secret when auth is enabled.
    pub fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let password = match (&cfg.auth_password_hash, &cfg.auth_password) {
            (Some(h), _) => {
                argon2::password_hash::phc::PasswordHash::new(h)
                    .map_err(|e| anyhow::anyhow!("invalid AUTH_PASSWORD_HASH: {e}"))?;
                Some(Password::Argon2(h.clone()))
            }
            (None, Some(p)) => Some(Password::Plain(p.clone())),
            (None, None) => None,
        };
        let secret = if password.is_none() {
            Vec::new()
        } else if let Some(s) = &cfg.auth_secret {
            s.as_bytes().to_vec()
        } else {
            load_or_create_secret(&cfg.data_dir.join(".secret"))?
        };
        Ok(Self::new(
            password,
            cfg.auth_username.clone(),
            secret,
            cfg.auth_ttl_seconds as i64,
        ))
    }

    fn new(password: Option<Password>, username: String, secret: Vec<u8>, ttl: i64) -> Self {
        Self {
            password,
            username,
            secret,
            ttl,
            limiter: Mutex::new(HashMap::new()),
        }
    }

    /// Test/demo helper: plain password auth with a fixed secret.
    pub fn with_plain_password(username: &str, password: &str, secret: &[u8], ttl: i64) -> Self {
        Self::new(
            Some(Password::Plain(password.into())),
            username.into(),
            secret.to_vec(),
            ttl,
        )
    }

    pub fn disabled() -> Self {
        Self::new(None, "admin".into(), Vec::new(), 0)
    }

    pub fn enabled(&self) -> bool {
        self.password.is_some()
    }

    /// Constant-time credential check.
    pub fn check_credentials(&self, username: &str, password: &str) -> bool {
        let Some(expected) = &self.password else {
            return false;
        };
        // Hash both sides so lengths never leak through the comparison.
        let user_ok =
            Sha256::digest(username.as_bytes()).ct_eq(&Sha256::digest(self.username.as_bytes()));
        let pass_ok = match expected {
            Password::Plain(p) => {
                Sha256::digest(password.as_bytes()).ct_eq(&Sha256::digest(p.as_bytes()))
            }
            Password::Argon2(h) => {
                let ok = Argon2::default()
                    .verify_password(password.as_bytes(), h.as_str())
                    .is_ok();
                subtle::Choice::from(ok as u8)
            }
        };
        bool::from(user_ok & pass_ok)
    }

    fn sign(&self, payload: &str) -> Vec<u8> {
        // HMAC accepts keys of any length, so this cannot fail.
        let mut mac = match HmacSha256::new_from_slice(&self.secret) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        mac.update(payload.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    /// Issues a token for `username`, valid `ttl` seconds after `now`.
    pub fn issue(&self, username: &str, now: i64) -> (String, i64) {
        let exp = now + self.ttl;
        let claims = serde_json::to_vec(&Claims {
            u: username.into(),
            exp,
        })
        .unwrap_or_default();
        let payload = B64.encode(claims);
        let sig = B64.encode(self.sign(&payload));
        (format!("{payload}.{sig}"), exp)
    }

    /// Returns the username if the token is authentic and not expired.
    pub fn verify(&self, token: &str, now: i64) -> Option<String> {
        if !self.enabled() {
            return None;
        }
        let (payload, sig) = token.split_once('.')?;
        let sig = B64.decode(sig).ok()?;
        let mut mac = HmacSha256::new_from_slice(&self.secret).ok()?;
        mac.update(payload.as_bytes());
        mac.verify_slice(&sig).ok()?; // constant time
        let claims: Claims = serde_json::from_slice(&B64.decode(payload).ok()?).ok()?;
        (claims.exp > now).then_some(claims.u)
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

fn load_or_create_secret(path: &Path) -> anyhow::Result<Vec<u8>> {
    if let Ok(s) = std::fs::read_to_string(path) {
        if let Ok(bytes) = B64.decode(s.trim()) {
            if bytes.len() >= 32 {
                return Ok(bytes);
            }
        }
    }
    let mut bytes = vec![0u8; 32];
    rand::fill(&mut bytes[..]);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    write_private(path, B64.encode(&bytes).as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(bytes)
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> Auth {
        Auth::with_plain_password("admin", "s3cret", b"0123456789abcdef0123456789abcdef", 3600)
    }

    #[test]
    fn credentials() {
        let a = auth();
        assert!(a.check_credentials("admin", "s3cret"));
        assert!(!a.check_credentials("admin", "s3cre"));
        assert!(!a.check_credentials("root", "s3cret"));
        assert!(!Auth::disabled().check_credentials("admin", ""));
    }

    #[test]
    fn token_roundtrip_and_expiry() {
        let a = auth();
        let (t, exp) = a.issue("admin", 1000);
        assert_eq!(exp, 4600);
        assert_eq!(a.verify(&t, 1001).as_deref(), Some("admin"));
        assert_eq!(a.verify(&t, 4600), None);
    }

    #[test]
    fn tampered_tokens_rejected() {
        let a = auth();
        let (t, _) = a.issue("admin", 1000);
        let (payload, sig) = t.split_once('.').unwrap();
        let forged = B64.encode(br#"{"u":"admin","exp":99999999999}"#);
        assert_eq!(a.verify(&format!("{forged}.{sig}"), 1001), None);
        assert_eq!(a.verify(&format!("{payload}.AAAA"), 1001), None);
        assert_eq!(a.verify("garbage", 1001), None);
        let other =
            Auth::with_plain_password("admin", "s3cret", b"another-secret-another-secret-xx", 3600);
        assert_eq!(other.verify(&t, 1001), None);
    }

    #[test]
    fn argon2_hash() {
        use argon2::password_hash::PasswordHasher;
        let hash = Argon2::default()
            .hash_password(b"hunter42")
            .unwrap()
            .to_string();
        let a = Auth::new(
            Some(Password::Argon2(hash)),
            "admin".into(),
            b"k".to_vec(),
            60,
        );
        assert!(a.check_credentials("admin", "hunter42"));
        assert!(!a.check_credentials("admin", "hunter43"));
    }

    #[test]
    fn rate_limit() {
        let a = auth();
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
        let a = auth();
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let t0 = Instant::now();
        for i in 0..4 {
            a.record_failure(ip, t0 + Duration::from_secs(i));
        }
        assert!(!a.record_failure(ip, t0 + Duration::from_secs(61)));
    }

    #[test]
    fn secret_file_is_persistent_and_private() {
        let dir = std::env::temp_dir().join(format!("constellation-test-{}", std::process::id()));
        let path = dir.join(".secret");
        let _ = std::fs::remove_file(&path);
        let s1 = load_or_create_secret(&path).unwrap();
        let s2 = load_or_create_secret(&path).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
