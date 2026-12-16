//! Scanners return normalized results; they never touch the database.
//! Only `store::ingest` persists them, so demo mode and tests share the real pipeline.

pub mod announce;
pub mod arp;
pub mod demo;
pub mod docker;
pub mod docker_actions;
pub mod docker_labels;
pub mod listeners;
pub mod netinfo;
pub mod nmap;
pub mod nmap_xml;
pub mod omada;
pub mod probes;
pub mod registry;
pub mod runner;
pub mod scheduler;
pub mod traffic;
pub mod x509;

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanType {
    Fast,
    Deep,
    Docker,
    All,
}

impl ScanType {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanType::Fast => "fast",
            ScanType::Deep => "deep",
            ScanType::Docker => "docker",
            ScanType::All => "all",
        }
    }
}

/// An open port found by a deep scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub port: u16,
    pub proto: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsGuess {
    pub name: String,
    pub family: Option<String>,
    pub accuracy: Option<i64>,
}

/// One local interface of the scanning machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalIface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub mac: Option<String>,
}

/// What the scanning machine (`self`) knows about itself.
#[derive(Debug, Clone, Default)]
pub struct LocalInfo {
    pub hostname: Option<String>,
    /// Interfaces kept after `EXCLUDE_IFACES` filtering.
    pub ifaces: Vec<LocalIface>,
    /// Every local IPv4 (including excluded interfaces such as docker0),
    /// used to recognise the scanner itself in nmap results.
    pub all_ips: Vec<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
}

impl LocalInfo {
    /// Primary IP: the one on the default route's subnet, else the first kept interface.
    pub fn primary_ip(&self) -> Option<Ipv4Addr> {
        let on_gw = self.gateway.and_then(|gw| {
            self.ifaces.iter().find(|i| {
                Ipv4Net::new(i.ip, i.prefix)
                    .map(|n| n.contains(&gw))
                    .unwrap_or(false)
            })
        });
        on_gw.or_else(|| self.ifaces.first()).map(|i| i.ip)
    }
}

/// A host seen alive by a discovery scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostObs {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    /// Smoothed round-trip time reported by nmap (`<times srtt>`), in microseconds.
    pub rtt_us: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct FastResult {
    pub subnets: Vec<Ipv4Net>,
    pub hosts: Vec<HostObs>,
    pub local: LocalInfo,
    /// Layer-2 view from an Omada controller (uplink, port, SSID, signal).
    pub l2: Vec<omada::L2Info>,
    /// `true` when `l2` is authoritative (the controller answered): stale `meta.l2` is cleared.
    pub l2_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepHost {
    pub obs: HostObs,
    pub ports: Vec<Port>,
    pub os: Option<OsGuess>,
}

#[derive(Debug, Clone, Default)]
pub struct DeepResult {
    pub hosts: Vec<DeepHost>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerNetwork {
    pub name: String,
    pub driver: Option<String>,
    pub cidr: Option<String>,
    pub gateway: Option<String>,
    pub internal: bool,
}

/// One container attachment to one Docker network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerNet {
    pub network: String,
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    pub mac: Option<String>,
    pub gateway: Option<String>,
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ContainerObs {
    pub name: String,
    pub id: String,
    pub image: String,
    /// running | exited | paused | restarting | created | dead
    pub status: String,
    /// healthy | unhealthy | starting
    pub health: Option<String>,
    pub network_mode: Option<String>,
    pub networks: Vec<ContainerNet>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub base_image: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    /// e.g. "0.0.0.0:443->443/tcp"
    pub published: Vec<String>,
    /// Deep analysis from `docker inspect` (runtime, security, mounts, limits); `Null` if unknown.
    pub details: serde_json::Value,
    /// Display labels and Traefik routes (see `docker_labels`).
    pub links: docker_labels::ContainerLinks,
    /// `RepoDigests` of the container's image (`name@sha256:…`), for the update check.
    pub repo_digests: Vec<String>,
    /// Ports the image or the container declares (`80/tcp`), published or not.
    pub exposed: Vec<String>,
    /// Configured host port bindings, kept while the container is stopped (`0.0.0.0:8080->80/tcp`).
    pub bindings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DockerResult {
    /// The daemon this result comes from.
    pub host: crate::config::DockerHost,
    /// Docker engine info, stored as `meta.docker` of the device running the daemon.
    pub info: serde_json::Value,
    pub networks: Vec<DockerNetwork>,
    pub containers: Vec<ContainerObs>,
}

/// Normalizes a MAC address to lowercase `aa:bb:cc:dd:ee:ff`; `None` if invalid.
pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || u8::from_str_radix(p, 16).is_err())
    {
        return None;
    }
    let mac = parts.join(":").to_ascii_lowercase();
    (mac != "00:00:00:00:00:00").then_some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_normalization() {
        assert_eq!(
            normalize_mac("00:1B:A9:77:88:99").as_deref(),
            Some("00:1b:a9:77:88:99")
        );
        assert_eq!(
            normalize_mac("00-1b-a9-77-88-99").as_deref(),
            Some("00:1b:a9:77:88:99")
        );
        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("zz:1b:a9:77:88:99"), None);
        assert_eq!(normalize_mac(""), None);
    }

    #[test]
    fn primary_ip_prefers_gateway_subnet() {
        let li = LocalInfo {
            ifaces: vec![
                LocalIface {
                    name: "a".into(),
                    ip: "10.0.0.2".parse().unwrap(),
                    prefix: 24,
                    mac: None,
                },
                LocalIface {
                    name: "b".into(),
                    ip: "10.0.1.2".parse().unwrap(),
                    prefix: 24,
                    mac: None,
                },
            ],
            gateway: Some("10.0.1.1".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(li.primary_ip(), Some("10.0.1.2".parse().unwrap()));
    }
}
