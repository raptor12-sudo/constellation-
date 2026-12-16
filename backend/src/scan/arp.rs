//! Layer-2 analysis of discovery results: locally administered (randomized) MACs, Proxy-ARP,
//! and the IP↔MAC bindings fed to the observation engine.
//!
//! The ARP requests themselves are sent by nmap (`-sn` uses ARP on local subnets) and completed
//! by the kernel neighbour table; this module only interprets what came back.

use std::collections::{HashMap, HashSet};

use super::HostObs;
use crate::observe::{ArpSource, Observation};

/// A MAC answering for more IPs than this is a Proxy-ARP device (router, firewall, Wi-Fi
/// extender doing MAC NAT): it is not used as the identity of those IPs.
pub const PROXY_ARP_THRESHOLD: usize = 10;

/// `true` for a locally administered MAC (U/L bit, 0x02 of the first octet), as used by the
/// "private address" features of iOS, Android and Windows.
pub fn is_randomized(mac: &str) -> bool {
    mac.get(0..2)
        .and_then(|b| u8::from_str_radix(b, 16).ok())
        .is_some_and(|b| b & 0x02 != 0 && b & 0x01 == 0)
}

/// MACs that answered for more than [`PROXY_ARP_THRESHOLD`] distinct IPs, with their IP count.
pub fn proxy_arp_macs(hosts: &[HostObs]) -> HashMap<String, usize> {
    let mut ips: HashMap<&str, HashSet<std::net::Ipv4Addr>> = HashMap::new();
    for h in hosts {
        if let Some(mac) = h.mac.as_deref() {
            ips.entry(mac).or_default().insert(h.ip);
        }
    }
    ips.into_iter()
        .filter(|(_, v)| v.len() > PROXY_ARP_THRESHOLD)
        .map(|(m, v)| (m.to_string(), v.len()))
        .collect()
}

/// One binding per host that came back with a MAC.
pub fn bindings(hosts: &[HostObs], source: ArpSource) -> Vec<Observation> {
    hosts
        .iter()
        .filter_map(|h| {
            h.mac.as_ref().map(|mac| Observation::ArpBinding {
                ip: h.ip,
                mac: mac.clone(),
                source,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(ip: &str, mac: Option<&str>) -> HostObs {
        HostObs {
            ip: ip.parse().unwrap(),
            mac: mac.map(String::from),
            vendor: None,
            hostname: None,
            rtt_us: None,
        }
    }

    #[test]
    fn randomized_mac_detection() {
        assert!(is_randomized("da:a1:19:00:00:01")); // 0xda = 1101_1010
        assert!(is_randomized("02:00:00:00:00:01"));
        assert!(!is_randomized("00:11:32:aa:bb:10")); // Synology OUI
        assert!(!is_randomized("03:00:00:00:00:01")); // multicast, not a host
        assert!(!is_randomized("zz"));
    }

    #[test]
    fn proxy_arp_needs_more_than_threshold_ips() {
        let mut hosts: Vec<HostObs> = (1..=PROXY_ARP_THRESHOLD)
            .map(|i| host(&format!("10.0.0.{i}"), Some("aa:aa:aa:aa:aa:aa")))
            .collect();
        hosts.push(host("10.0.0.200", Some("bb:bb:bb:bb:bb:bb")));
        assert!(proxy_arp_macs(&hosts).is_empty());
        hosts.push(host("10.0.0.99", Some("aa:aa:aa:aa:aa:aa")));
        let p = proxy_arp_macs(&hosts);
        assert_eq!(p.get("aa:aa:aa:aa:aa:aa"), Some(&(PROXY_ARP_THRESHOLD + 1)));
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn bindings_skip_hosts_without_mac() {
        let b = bindings(
            &[
                host("10.0.0.1", Some("aa:aa:aa:aa:aa:aa")),
                host("10.0.0.2", None),
            ],
            ArpSource::Sweep,
        );
        assert_eq!(b.len(), 1);
    }
}
