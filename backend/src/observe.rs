//! Observation engine: normalized facts produced by any collector.
//!
//! Discovery (nmap sweep), the optional passive sniffer, SNMP and, later, remote collectors all
//! describe what they saw with the same [`Observation`] values, grouped in a [`Batch`] tagged
//! with the collector that produced it. Collectors never touch the database: only
//! `store::observe::record` persists a batch. This keeps discovery independent of passive
//! capture: each one feeds the same sink on its own and works without the other.

use std::{collections::BTreeMap, net::Ipv4Addr};

use serde::{Deserialize, Serialize};

/// Collector id of the local Constellation instance. Remote collectors use their own id.
pub const LOCAL_COLLECTOR: &str = "local";

/// How an IP↔MAC binding was learnt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArpSource {
    /// Active discovery (nmap ARP ping, completed by the kernel neighbour table).
    Sweep,
    /// An ARP reply or gratuitous ARP seen by the passive sniffer.
    Passive,
    /// A DHCP ACK seen by the passive sniffer (`yiaddr` ↔ `chaddr`).
    DhcpAck,
}

impl ArpSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ArpSource::Sweep => "sweep",
            ArpSource::Passive => "passive",
            ArpSource::DhcpAck => "dhcp_ack",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Observation {
    /// `ip` was answered for (or claimed) by `mac`.
    ArpBinding {
        ip: Ipv4Addr,
        mac: String,
        source: ArpSource,
    },
    /// Certificate served on `ip:port`.
    TlsCert(CertObs),
    /// Landing page of a web service on `ip:port`.
    WebPage(WebObs),
    /// A service the device announces itself on the LAN (mDNS / DNS-SD, SSDP / UPnP).
    Announcement(AnnounceObs),
}

/// Discovery protocol of an [`AnnounceObs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnounceProto {
    Mdns,
    Ssdp,
}

impl AnnounceProto {
    pub fn as_str(self) -> &'static str {
        match self {
            AnnounceProto::Mdns => "mdns",
            AnnounceProto::Ssdp => "ssdp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnounceObs {
    /// Source address of the answer (the device that announces).
    pub ip: Ipv4Addr,
    pub proto: AnnounceProto,
    /// DNS-SD service type (`_ipp._tcp`) or UPnP device type (`urn:…:device:…:1`).
    pub service: String,
    /// DNS-SD instance name or UPnP device UUID; empty when unknown.
    pub instance: String,
    /// Whitelisted technical fields only (model, manufacturer, port…).
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertObs {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub cert: crate::scan::x509::CertInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebObs {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub tls: bool,
    pub status: u16,
    pub title: Option<String>,
    pub server: Option<String>,
    /// Shodan-compatible favicon hash.
    pub favicon_mmh3: Option<i32>,
}

/// What one collector saw during one pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    pub collector: String,
    pub ts: i64,
    pub items: Vec<Observation>,
}

impl Batch {
    pub fn local(ts: i64, items: Vec<Observation>) -> Self {
        Self {
            collector: LOCAL_COLLECTOR.into(),
            ts,
            items,
        }
    }
}
