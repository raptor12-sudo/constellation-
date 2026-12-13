//! Startup configuration (environment variables) and runtime settings (persisted, editable).

use std::{net::IpAddr, path::PathBuf};

use anyhow::{Context, bail};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

/// Immutable configuration read once from the environment at startup.
#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub bind_addr: IpAddr,
    pub data_dir: PathBuf,
    pub auth_username: String,
    pub auth_password: Option<String>,
    pub auth_password_hash: Option<String>,
    pub auth_secret: Option<String>,
    pub auth_ttl_seconds: u64,
    pub exclude_ifaces: Vec<String>,
    pub min_auto_prefix: u8,
    pub deep_args: Option<Vec<String>>,
    pub docker_host: Option<String>,
    pub stale_days: u64,
    pub demo: bool,
    /// mDNS / SSDP announcement discovery after each fast scan (`LAN_DISCOVERY`).
    pub lan_discovery: bool,
    /// Initial values for the runtime settings (env defaults).
    pub env_settings: Settings,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Builds the config from an arbitrary key lookup (used by tests).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        fn num<T: std::str::FromStr>(
            v: Option<String>,
            key: &str,
            default: T,
        ) -> anyhow::Result<T> {
            match v {
                Some(s) => s
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid value for {key}: {s:?}")),
                None => Ok(default),
            }
        }
        fn boolean(v: Option<String>, key: &str, default: bool) -> anyhow::Result<bool> {
            match v.as_deref().map(str::to_ascii_lowercase).as_deref() {
                None => Ok(default),
                Some("1" | "true" | "yes" | "on") => Ok(true),
                Some("0" | "false" | "no" | "off") => Ok(false),
                Some(o) => bail!("invalid boolean for {key}: {o:?}"),
            }
        }

        let subnets: Vec<String> = get("SCAN_SUBNETS")
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let env_settings = Settings {
            subnets,
            intervals: Triple {
                fast: num(get("FASTSCAN_INTERVAL"), "FASTSCAN_INTERVAL", 300)?,
                deep: num(get("DEEPSCAN_INTERVAL"), "DEEPSCAN_INTERVAL", 3600)?,
                docker: num(get("DOCKERSCAN_INTERVAL"), "DOCKERSCAN_INTERVAL", 60)?,
            },
            enabled: Triple {
                fast: true,
                deep: true,
                docker: true,
            },
            deep_top_ports: num(get("DEEPSCAN_TOP_PORTS"), "DEEPSCAN_TOP_PORTS", 200)?,
            deep_containers: boolean(get("DEEPSCAN_CONTAINERS"), "DEEPSCAN_CONTAINERS", true)?,
        };
        env_settings
            .validate()
            .map_err(|e| anyhow::anyhow!("invalid scan settings from environment: {e}"))?;

        let min_auto_prefix: u8 = num(get("MIN_AUTO_PREFIX"), "MIN_AUTO_PREFIX", 22)?;
        if !(16..=30).contains(&min_auto_prefix) {
            bail!("MIN_AUTO_PREFIX must be between 16 and 30");
        }

        Ok(Self {
            port: num(get("PORT"), "PORT", 8080)?,
            bind_addr: get("BIND_ADDR")
                .unwrap_or_else(|| "0.0.0.0".into())
                .parse()
                .context("invalid BIND_ADDR")?,
            data_dir: get("DATA_DIR").unwrap_or_else(|| "/data".into()).into(),
            auth_username: get("AUTH_USERNAME").unwrap_or_else(|| "admin".into()),
            auth_password: get("AUTH_PASSWORD"),
            auth_password_hash: get("AUTH_PASSWORD_HASH"),
            auth_secret: get("AUTH_SECRET"),
            auth_ttl_seconds: num(get("AUTH_TTL_SECONDS"), "AUTH_TTL_SECONDS", 86_400)?,
            exclude_ifaces: get("EXCLUDE_IFACES")
                .unwrap_or_else(|| "lo,docker,br-,veth,virbr,tailscale,wt,wg,zt".into())
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            min_auto_prefix,
            deep_args: get("DEEPSCAN_ARGS")
                .map(|s| s.split_whitespace().map(str::to_string).collect()),
            docker_host: get("DOCKER_HOST"),
            stale_days: num(get("STALE_DAYS"), "STALE_DAYS", 7)?,
            demo: boolean(get("DEMO"), "DEMO", false)?,
            lan_discovery: boolean(get("LAN_DISCOVERY"), "LAN_DISCOVERY", true)?,
            env_settings,
        })
    }

    pub fn auth_enabled(&self) -> bool {
        self.auth_password.is_some() || self.auth_password_hash.is_some()
    }
}

/// A value per scheduled scan type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Triple<T> {
    pub fast: T,
    pub deep: T,
    pub docker: T,
}

/// Runtime scan settings. Env provides the initial values; values saved from the UI win.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// CIDRs to scan. Empty = auto-detect from local interfaces.
    pub subnets: Vec<String>,
    /// Intervals in seconds. 0 disables the scheduled scan.
    pub intervals: Triple<u64>,
    pub enabled: Triple<bool>,
    pub deep_top_ports: u32,
    pub deep_containers: bool,
}

pub const MAX_SUBNETS: usize = 16;
pub const MIN_SUBNET_PREFIX: u8 = 16;
/// Lower bound for a non-zero interval, to avoid hammering the network.
pub const MIN_INTERVAL_SECS: u64 = 30;

impl Settings {
    /// Validates and returns the parsed subnets.
    pub fn validate(&self) -> Result<Vec<Ipv4Net>, String> {
        if self.subnets.len() > MAX_SUBNETS {
            return Err(format!("au maximum {MAX_SUBNETS} sous-réseaux"));
        }
        let mut out = Vec::with_capacity(self.subnets.len());
        for s in &self.subnets {
            let net = parse_subnet(s)?;
            if !out.contains(&net) {
                out.push(net);
            }
        }
        for (name, v) in [
            ("fast", self.intervals.fast),
            ("deep", self.intervals.deep),
            ("docker", self.intervals.docker),
        ] {
            if v != 0 && v < MIN_INTERVAL_SECS {
                return Err(format!(
                    "intervalle {name} : 0 (désactivé) ou au moins {MIN_INTERVAL_SECS} s"
                ));
            }
            if v > 7 * 86_400 {
                return Err(format!("intervalle {name} : au plus 7 jours"));
            }
        }
        if !(1..=1000).contains(&self.deep_top_ports) {
            return Err("top ports : entre 1 et 1000".into());
        }
        Ok(out)
    }
}

/// Parses a CIDR, requiring a prefix of at least /16. A bare IP is rejected.
pub fn parse_subnet(s: &str) -> Result<Ipv4Net, String> {
    let net: Ipv4Net = s
        .trim()
        .parse()
        .map_err(|_| format!("CIDR invalide : {s:?}"))?;
    if net.prefix_len() < MIN_SUBNET_PREFIX {
        return Err(format!(
            "{s} : préfixe trop large (minimum /{MIN_SUBNET_PREFIX})"
        ));
    }
    Ok(net.trunc())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cfg(pairs: &[(&str, &str)]) -> anyhow::Result<Config> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn defaults() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.port, 8080);
        assert!(!c.auth_enabled());
        assert_eq!(
            c.env_settings.intervals,
            Triple {
                fast: 300,
                deep: 3600,
                docker: 60
            }
        );
        assert_eq!(c.env_settings.deep_top_ports, 200);
        assert!(c.exclude_ifaces.contains(&"br-".to_string()));
        assert!(!c.demo);
    }

    #[test]
    fn parses_env() {
        let c = cfg(&[
            ("SCAN_SUBNETS", "10.10.20.0/24, 10.10.40.7/24"),
            ("AUTH_PASSWORD", "pw"),
            ("DEMO", "true"),
            ("DEEPSCAN_ARGS", "-sT  --top-ports 10"),
        ])
        .unwrap();
        assert!(c.auth_enabled() && c.demo);
        let nets = c.env_settings.validate().unwrap();
        assert_eq!(nets[1].to_string(), "10.10.40.0/24");
        assert_eq!(c.deep_args.unwrap(), vec!["-sT", "--top-ports", "10"]);
    }

    #[test]
    fn rejects_bad_values() {
        assert!(cfg(&[("SCAN_SUBNETS", "10.0.0.0/8")]).is_err());
        assert!(cfg(&[("SCAN_SUBNETS", "nope")]).is_err());
        assert!(cfg(&[("FASTSCAN_INTERVAL", "5")]).is_err());
        assert!(cfg(&[("DEMO", "maybe")]).is_err());
        assert!(cfg(&[("FASTSCAN_INTERVAL", "0")]).is_ok());
    }

    #[test]
    fn subnet_limits() {
        let mut s = cfg(&[]).unwrap().env_settings;
        s.subnets = (0..17).map(|i| format!("10.0.{i}.0/24")).collect();
        assert!(s.validate().is_err());
        assert!(parse_subnet("192.168.1.1").is_err());
        assert!(parse_subnet("10.1.0.0/15").is_err());
        assert!(parse_subnet("10.1.0.0/16").is_ok());
        assert!(parse_subnet("10.1.0.0/24; rm -rf /").is_err());
    }
}
