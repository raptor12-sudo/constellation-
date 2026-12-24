//! Startup configuration (environment variables) and runtime settings (persisted, editable).

use std::{net::IpAddr, path::PathBuf};

use anyhow::{Context, bail};
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

/// Most numbered Docker hosts read (`DOCKER_HOST_1_URL` … `DOCKER_HOST_32_URL`).
pub const MAX_DOCKER_HOSTS: usize = 32;
const DEFAULT_DOCKER_SOCKET: &str = "unix:///var/run/docker.sock";

/// A Docker daemon to read, local socket or remote API (socket proxy over TCP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerHost {
    /// Stable key: `local` for `DOCKER_HOST`, `hN` for `DOCKER_HOST_N_URL`.
    pub key: String,
    pub url: String,
    /// Display name (`…_NAME`); the daemon's own name when unset.
    pub name: Option<String>,
    /// Host name or IP used in the links to published ports (`…_PUBLIC_HOSTNAME`).
    pub public_hostname: Option<String>,
    /// First host of the list: its containers keep the historical ids (`ctr:<name>`), the others
    /// are prefixed with their key (`ctr:<key>/<name>`).
    pub primary: bool,
}

impl Default for DockerHost {
    fn default() -> Self {
        Self {
            key: "local".into(),
            url: DEFAULT_DOCKER_SOCKET.into(),
            name: None,
            public_hostname: None,
            primary: true,
        }
    }
}

impl DockerHost {
    /// Prefix of the container and network ids of this host.
    pub fn id_prefix(&self) -> String {
        if self.primary {
            String::new()
        } else {
            format!("{}/", self.key)
        }
    }

    /// Whether this daemon runs on the Constellation machine itself: the `DOCKER_HOST` socket
    /// (or socket proxy) and any unix socket.
    pub fn is_local(&self) -> bool {
        self.key == "local" || self.url.starts_with("unix://")
    }

    /// Host part of a `tcp://` / `http://` URL.
    pub fn url_host(&self) -> Option<&str> {
        let rest = self
            .url
            .strip_prefix("tcp://")
            .or_else(|| self.url.strip_prefix("http://"))?;
        let host = rest.split(['/', '?']).next()?;
        let host = match host.strip_prefix('[') {
            Some(v6) => v6.split(']').next()?,
            None => host.rsplit_once(':').map_or(host, |(h, _)| h),
        };
        (!host.is_empty()).then_some(host)
    }
}

/// Comma-separated addresses or CIDRs.
fn networks(v: Option<String>, key: &str) -> anyhow::Result<Vec<IpNet>> {
    v.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| anyhow::anyhow!("invalid value for {key}: {s:?}"))
        })
        .collect()
}

fn docker_hosts(get: &impl Fn(&str) -> Option<String>) -> anyhow::Result<Vec<DockerHost>> {
    let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let mut hosts = Vec::new();
    for n in 1..=MAX_DOCKER_HOSTS {
        let Some(url) = clean(get(&format!("DOCKER_HOST_{n}_URL"))) else {
            continue;
        };
        hosts.push(DockerHost {
            key: format!("h{n}"),
            url,
            name: clean(get(&format!("DOCKER_HOST_{n}_NAME"))),
            public_hostname: clean(get(&format!("DOCKER_HOST_{n}_PUBLIC_HOSTNAME"))),
            primary: false,
        });
    }
    // `DOCKER_HOST` (or the default socket) comes first, unless only numbered hosts are set.
    let primary = clean(get("DOCKER_HOST"));
    if primary.is_some() || hosts.is_empty() {
        hosts.insert(
            0,
            DockerHost {
                key: "local".into(),
                url: primary.unwrap_or_else(|| DEFAULT_DOCKER_SOCKET.into()),
                name: clean(get("DOCKER_HOST_NAME")),
                public_hostname: clean(get("DOCKER_HOST_PUBLIC_HOSTNAME")),
                primary: false,
            },
        );
    }
    for h in &hosts {
        if !["unix://", "tcp://", "http://"]
            .iter()
            .any(|p| h.url.starts_with(p))
        {
            bail!(
                "invalid Docker URL {:?} for host {}: expected unix://, tcp:// or http://",
                h.url,
                h.key
            );
        }
    }
    if let Some(first) = hosts.first_mut() {
        first.primary = true;
    }
    Ok(hosts)
}

/// Immutable configuration read once from the environment at startup.
#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub bind_addr: IpAddr,
    pub data_dir: PathBuf,
    pub auth_username: String,
    pub auth_password: Option<String>,
    pub auth_password_hash: Option<String>,
    pub auth_ttl_seconds: u64,
    /// Reverse proxies whose `X-Forwarded-For` is believed (`TRUSTED_PROXIES`, none by default).
    pub trusted_proxies: Vec<IpNet>,
    pub exclude_ifaces: Vec<String>,
    pub min_auto_prefix: u8,
    pub deep_args: Option<Vec<String>>,
    /// Docker daemons to read: `DOCKER_HOST` and `DOCKER_HOST_N_URL` (see [`DockerHost`]).
    pub docker_hosts: Vec<DockerHost>,
    pub stale_days: u64,
    pub demo: bool,
    /// mDNS / SSDP announcement discovery after each fast scan (`LAN_DISCOVERY`).
    pub lan_discovery: bool,
    /// Compare running images with their registry (`IMAGE_UPDATE_CHECK`, off by default: the
    /// only outbound call Constellation can make).
    pub image_update_check: bool,
    /// Start / stop / restart / update containers (`DOCKER_ACTIONS`, off by default: needs
    /// write access to the Docker API).
    pub docker_actions: bool,
    /// Passive capture with tcpdump (`TRAFFIC_CAPTURE`, off by default).
    pub traffic_capture: bool,
    /// Interface given to tcpdump (`TRAFFIC_IFACE`); default: the one facing the gateway.
    pub traffic_iface: Option<String>,
    /// Daily check for a new release on github.com (`UPDATE_CHECK`, off by default).
    pub update_check: bool,
    /// GitHub repository of the releases (`UPDATE_REPO`).
    pub update_repo: String,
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

        // The demo has nothing to protect and makes no outbound call: its features default on.
        let demo = boolean(get("DEMO"), "DEMO", false)?;
        let lan_discovery = boolean(get("LAN_DISCOVERY"), "LAN_DISCOVERY", true)?;
        let image_update_check = boolean(get("IMAGE_UPDATE_CHECK"), "IMAGE_UPDATE_CHECK", demo)?;
        let docker_actions = boolean(get("DOCKER_ACTIONS"), "DOCKER_ACTIONS", demo)?;
        let traffic_capture = boolean(get("TRAFFIC_CAPTURE"), "TRAFFIC_CAPTURE", demo)?;
        let traffic_iface = get("TRAFFIC_IFACE").filter(|s| !s.trim().is_empty());
        let update_check = boolean(get("UPDATE_CHECK"), "UPDATE_CHECK", false)?;
        let update_repo = get("UPDATE_REPO")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "raptor12-sudo/constellation-".into());
        if !crate::update::valid_repo(&update_repo) {
            bail!("invalid UPDATE_REPO: {update_repo:?} (owner/name)");
        }
        if let Some(i) = &traffic_iface {
            if !crate::scan::traffic::valid_iface(i) {
                bail!("invalid TRAFFIC_IFACE: {i:?}");
            }
        }
        let env_settings = Settings {
            features: Some(FeatureFlags {
                lan_discovery,
                image_update_check,
                docker_actions,
                traffic_capture,
                update_check,
            }),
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
            auth_ttl_seconds: num(get("AUTH_TTL_SECONDS"), "AUTH_TTL_SECONDS", 86_400)?,
            trusted_proxies: networks(get("TRUSTED_PROXIES"), "TRUSTED_PROXIES")?,
            exclude_ifaces: get("EXCLUDE_IFACES")
                .unwrap_or_else(|| "lo,docker,br-,veth,virbr,tailscale,wt,wg,zt".into())
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            min_auto_prefix,
            deep_args: get("DEEPSCAN_ARGS")
                .map(|s| s.split_whitespace().map(str::to_string).collect()),
            docker_hosts: docker_hosts(&get)?,
            stale_days: num(get("STALE_DAYS"), "STALE_DAYS", 7)?,
            demo,
            lan_discovery,
            image_update_check,
            docker_actions,
            traffic_capture,
            traffic_iface,
            update_check,
            update_repo,
            env_settings,
        })
    }

    /// Only the demo may run without a password.
    pub fn auth_enabled(&self) -> bool {
        !self.demo || self.auth_password.is_some() || self.auth_password_hash.is_some()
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
    /// Optional features. `None` in settings saved before they existed: the environment's
    /// values apply (see `initial_settings`).
    #[serde(default)]
    pub features: Option<FeatureFlags>,
}

/// Features the UI can turn on and off (the environment gives their initial values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureFlags {
    /// mDNS / SSDP after each fast scan (`LAN_DISCOVERY`).
    pub lan_discovery: bool,
    /// Registry digest check after each Docker scan (`IMAGE_UPDATE_CHECK`).
    pub image_update_check: bool,
    /// Start / stop / restart / update containers (`DOCKER_ACTIONS`).
    pub docker_actions: bool,
    /// Passive traffic capture with tcpdump (`TRAFFIC_CAPTURE`). Absent in older saves.
    #[serde(default)]
    pub traffic_capture: bool,
    /// Daily check for a new release (`UPDATE_CHECK`). Absent in older saves.
    #[serde(default)]
    pub update_check: bool,
}

impl Settings {
    /// Effective features (environment values when none were saved).
    pub fn flags(&self, cfg: &Config) -> FeatureFlags {
        self.features.unwrap_or(FeatureFlags {
            lan_discovery: cfg.lan_discovery,
            image_update_check: cfg.image_update_check,
            docker_actions: cfg.docker_actions,
            traffic_capture: cfg.traffic_capture,
            update_check: cfg.update_check,
        })
    }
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
        assert!(
            c.auth_enabled(),
            "a password is always needed, except in demo"
        );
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

    #[test]
    fn trusted_proxies_are_addresses_or_networks() {
        assert!(cfg(&[]).unwrap().trusted_proxies.is_empty());
        let c = cfg(&[("TRUSTED_PROXIES", "127.0.0.1, 10.0.0.0/24,::1")]).unwrap();
        let all: Vec<String> = c.trusted_proxies.iter().map(|n| n.to_string()).collect();
        assert_eq!(all, ["127.0.0.1/32", "10.0.0.0/24", "::1/128"]);
        assert!(cfg(&[("TRUSTED_PROXIES", "proxy.lan")]).is_err());
    }

    #[test]
    fn docker_hosts_follow_the_dockpeek_variables() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.docker_hosts.len(), 1);
        assert_eq!(c.docker_hosts[0].url, "unix:///var/run/docker.sock");
        assert!(c.docker_hosts[0].primary && c.docker_hosts[0].is_local());
        assert_eq!(c.docker_hosts[0].id_prefix(), "");

        let c = cfg(&[
            ("DOCKER_HOST", "tcp://socket-proxy:2375"),
            ("DOCKER_HOST_2_URL", "tcp://192.168.1.100:2375"),
            ("DOCKER_HOST_2_NAME", "Production"),
            ("DOCKER_HOST_2_PUBLIC_HOSTNAME", "prod.lan"),
            ("DOCKER_HOST_3_URL", "http://[fd00::5]:2375"),
        ])
        .unwrap();
        let keys: Vec<&str> = c.docker_hosts.iter().map(|h| h.key.as_str()).collect();
        assert_eq!(keys, ["local", "h2", "h3"]);
        assert!(c.docker_hosts[0].is_local(), "DOCKER_HOST is this machine");
        let prod = &c.docker_hosts[1];
        assert!(!prod.primary && !prod.is_local());
        assert_eq!(prod.url_host(), Some("192.168.1.100"));
        assert_eq!(prod.id_prefix(), "h2/");
        assert_eq!(prod.name.as_deref(), Some("Production"));
        assert_eq!(prod.public_hostname.as_deref(), Some("prod.lan"));
        assert_eq!(c.docker_hosts[2].url_host(), Some("fd00::5"));

        // Only numbered hosts: no implicit local socket, the first one is primary.
        let c = cfg(&[("DOCKER_HOST_1_URL", "unix:///var/run/docker.sock")]).unwrap();
        assert_eq!(c.docker_hosts.len(), 1);
        assert_eq!(c.docker_hosts[0].key, "h1");
        assert!(c.docker_hosts[0].primary);

        assert!(cfg(&[("DOCKER_HOST_1_URL", "ssh://pi@nas")]).is_err());
    }
}
