//! Local network detection via `ip -j addr` / `ip -j route show default`.

use std::net::Ipv4Addr;

use anyhow::Context;
use ipnet::Ipv4Net;
use serde::Deserialize;
use tokio::process::Command;

use super::{LocalIface, LocalInfo, normalize_mac};

#[derive(Debug, Deserialize)]
struct IpLink {
    ifname: String,
    #[serde(default)]
    flags: Vec<String>,
    address: Option<String>,
    #[serde(default)]
    addr_info: Vec<AddrInfo>,
}

#[derive(Debug, Deserialize)]
struct AddrInfo {
    family: String,
    local: Option<String>,
    prefixlen: Option<u8>,
}

#[derive(Debug, Deserialize)]
struct Route {
    gateway: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NetDetect {
    pub local: LocalInfo,
    /// Subnets to scan when `SCAN_SUBNETS` is empty.
    pub auto_subnets: Vec<Ipv4Net>,
    /// Human-readable warnings (French, shown in the journal).
    pub warnings: Vec<String>,
}

/// Pure analysis of `ip -j addr show` and `ip -j route show default` output.
pub fn analyze(
    addr_json: &str,
    route_json: &str,
    exclude: &[String],
    min_auto_prefix: u8,
) -> anyhow::Result<NetDetect> {
    let links: Vec<IpLink> =
        serde_json::from_str(addr_json).context("invalid `ip -j addr` output")?;
    let routes: Vec<Route> = if route_json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(route_json).context("invalid `ip -j route` output")?
    };

    let mut out = NetDetect::default();
    out.local.gateway = routes
        .iter()
        .find_map(|r| r.gateway.as_deref()?.parse().ok());

    for link in &links {
        let loopback = link.flags.iter().any(|f| f == "LOOPBACK");
        let up = link.flags.iter().any(|f| f == "UP");
        let excluded = exclude
            .iter()
            .any(|p| !p.is_empty() && link.ifname.starts_with(p.as_str()));
        for a in link.addr_info.iter().filter(|a| a.family == "inet") {
            let (Some(ip), Some(prefix)) = (
                a.local.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok()),
                a.prefixlen,
            ) else {
                continue;
            };
            if loopback || ip.is_loopback() {
                continue;
            }
            out.local.all_ips.push(ip);
            if !up || excluded {
                continue;
            }
            out.local.ifaces.push(LocalIface {
                name: link.ifname.clone(),
                ip,
                prefix,
                mac: link.address.as_deref().and_then(normalize_mac),
            });
            if prefix > 30 {
                continue; // point-to-point, nothing to discover
            }
            let mut net = Ipv4Net::new(ip, prefix)?.trunc();
            if prefix < min_auto_prefix {
                let reduced = Ipv4Net::new(ip, 24)?.trunc();
                out.warnings.push(format!(
                    "{} : réseau {net} plus large que /{min_auto_prefix}, réduit à {reduced}",
                    link.ifname
                ));
                net = reduced;
            }
            if !out.auto_subnets.contains(&net) {
                out.auto_subnets.push(net);
            }
        }
    }
    Ok(out)
}

async fn run_ip(args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new("ip")
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .context("cannot run `ip` (is iproute2 installed?)")?;
    if !out.status.success() {
        anyhow::bail!(
            "`ip {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// One IPv4 entry of the kernel neighbour (ARP) table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: std::net::Ipv4Addr,
    pub mac: String,
    /// REACHABLE / DELAY / PROBE: confirmed recently, so the host is alive.
    /// STALE / PERMANENT: only used to complete a MAC, never as proof of life.
    pub alive: bool,
}

/// Parses `ip -j neigh show` output. Incomplete and failed entries are dropped.
pub fn parse_neigh(json: &str) -> Vec<Neighbor> {
    use serde_json::Value;
    let Ok(Value::Array(rows)) = serde_json::from_str::<Value>(json) else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|r| {
            let ip = r.get("dst")?.as_str()?.parse().ok()?;
            let mac = super::normalize_mac(r.get("lladdr")?.as_str()?)?;
            let states: Vec<&str> = r
                .get("state")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if states
                .iter()
                .any(|s| matches!(*s, "FAILED" | "INCOMPLETE" | "NOARP"))
            {
                return None;
            }
            let alive = states
                .iter()
                .any(|s| matches!(*s, "REACHABLE" | "DELAY" | "PROBE"));
            Some(Neighbor { ip, mac, alive })
        })
        .collect()
}

/// Reads the kernel neighbour table: passive, sends no packet. Empty on error.
pub async fn neighbors() -> Vec<Neighbor> {
    run_ip(&["-j", "-4", "neigh", "show"])
        .await
        .map(|j| parse_neigh(&j))
        .unwrap_or_default()
}

/// Reads the live network configuration of the machine.
pub async fn gather(exclude: &[String], min_auto_prefix: u8) -> anyhow::Result<NetDetect> {
    let addr = run_ip(&["-j", "addr", "show"]).await?;
    let route = run_ip(&["-j", "route", "show", "default"])
        .await
        .unwrap_or_default();
    let mut d = analyze(&addr, &route, exclude, min_auto_prefix)?;
    d.local.hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str = include_str!("../../tests/fixtures/ip_addr.json");
    const ROUTE: &str = include_str!("../../tests/fixtures/ip_route_default.json");

    fn exclude() -> Vec<String> {
        "lo,docker,br-,veth,virbr,tailscale,wt,wg,zt"
            .split(',')
            .map(String::from)
            .collect()
    }

    #[test]
    fn detects_interfaces_subnets_and_gateway() {
        let d = analyze(ADDR, ROUTE, &exclude(), 22).unwrap();
        let names: Vec<&str> = d.local.ifaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["eth0", "brlab", "wide0"]);
        assert_eq!(d.local.gateway, Some("192.0.2.1".parse().unwrap()));
        let subnets: Vec<String> = d.auto_subnets.iter().map(|n| n.to_string()).collect();
        assert_eq!(
            subnets,
            vec!["192.0.2.0/24", "10.10.20.0/24", "172.30.5.0/24"]
        );
        // The /16 got reduced with a warning.
        assert_eq!(d.warnings.len(), 1);
        assert!(d.warnings[0].contains("172.30.0.0/16"));
        // docker0 is excluded from scanning but still recognised as a local IP.
        assert!(d.local.all_ips.contains(&"172.17.0.1".parse().unwrap()));
        assert!(!d.local.all_ips.contains(&"127.0.0.1".parse().unwrap()));
        assert_eq!(d.local.ifaces[0].mac.as_deref(), Some("02:fc:00:00:00:01"));
        assert_eq!(d.local.primary_ip(), Some("192.0.2.2".parse().unwrap()));
    }

    #[test]
    fn wide_prefix_kept_when_allowed() {
        let d = analyze(ADDR, ROUTE, &exclude(), 16).unwrap();
        assert!(
            d.auto_subnets
                .iter()
                .any(|n| n.to_string() == "172.30.0.0/16")
        );
        assert!(d.warnings.is_empty());
    }

    #[test]
    fn neighbour_table() {
        let j = r#"[
          {"dst":"192.0.2.10","dev":"eth0","lladdr":"AA:BB:CC:00:00:10","state":["REACHABLE"]},
          {"dst":"192.0.2.11","dev":"eth0","lladdr":"aa:bb:cc:00:00:11","state":["STALE"]},
          {"dst":"192.0.2.12","dev":"eth0","state":["FAILED"]},
          {"dst":"192.0.2.13","dev":"eth0","lladdr":"aa:bb:cc:00:00:13","state":["INCOMPLETE"]}
        ]"#;
        let n = parse_neigh(j);
        assert_eq!(n.len(), 2);
        assert!(n[0].alive && !n[1].alive);
        assert_eq!(n[0].mac, "aa:bb:cc:00:00:10");
        assert!(parse_neigh("garbage").is_empty());
    }

    #[test]
    fn no_default_route() {
        let d = analyze(ADDR, "", &exclude(), 22).unwrap();
        assert_eq!(d.local.gateway, None);
        assert!(analyze("not json", "", &exclude(), 22).is_err());
    }
}
