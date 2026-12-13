//! LAN service announcements: mDNS / DNS-SD and SSDP / UPnP.
//!
//! Both are queried actively, once per discovery pass, from an ephemeral UDP port:
//! - mDNS: a legacy unicast query (RFC 6762 §6.7) to 224.0.0.251:5353 asking for the PTR records
//!   of common service types and of `_services._dns-sd._udp.local`; responders answer in unicast
//!   to our port, usually with SRV / TXT records in the additional section.
//! - SSDP: an `M-SEARCH ssdp:all` to 239.255.255.250:1900; each answer may point to a device
//!   description (XML) which is fetched only from the answering device itself, in plain HTTP.
//!
//! Only interfaces inside the authorized subnets send queries, and only answers whose source is
//! inside them are kept. Minimization: a fixed whitelist of technical TXT keys is kept (model,
//! manufacturer…); no other TXT content is stored.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Mutex,
    time::{Duration, Instant},
};

use futures_util::future::join_all;
use ipnet::Ipv4Net;
use quick_xml::{Reader, events::Event};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::observe::{AnnounceObs, AnnounceProto};

const MDNS_GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
const SSDP_GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
/// How long answers to the first mDNS round are collected.
const MDNS_WAIT: Duration = Duration::from_millis(1500);
/// Second round, for service types learnt from `_services._dns-sd._udp`.
const MDNS_WAIT_2: Duration = Duration::from_millis(1000);
/// M-SEARCH uses MX 2: devices answer within 2 s.
const SSDP_WAIT: Duration = Duration::from_millis(2600);
const DESC_TIMEOUT: Duration = Duration::from_secs(2);
const DESC_MAX: usize = 64 * 1024;
/// Device descriptions fetched per pass, at most.
const DESC_PER_PASS: usize = 24;
/// Descriptions are fetched again after a day.
const DESC_TTL: i64 = 86_400;
/// Answers read per socket, at most (a noisy network cannot make us loop forever).
const MAX_PACKETS: usize = 512;
const MAX_VALUE: usize = 128;

/// Service types asked for in the first round.
pub const SERVICES: &[&str] = &[
    "_services._dns-sd._udp",
    "_ipp._tcp",
    "_ipps._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_scanner._tcp",
    "_uscan._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_googlecast._tcp",
    "_amzn-wplay._tcp",
    "_androidtvremote2._tcp",
    "_spotify-connect._tcp",
    "_sonos._tcp",
    "_hap._tcp",
    "_hap._udp",
    "_matter._tcp",
    "_esphomelib._tcp",
    "_home-assistant._tcp",
    "_smb._tcp",
    "_afpovertcp._tcp",
    "_adisk._tcp",
    "_nfs._tcp",
    "_ssh._tcp",
    "_device-info._tcp",
    "_companion-link._tcp",
    "_axis-video._tcp",
    "_rtsp._tcp",
    "_http._tcp",
];

/// TXT keys kept (lower case). Everything else is dropped.
const TXT_KEYS: &[&str] = &[
    "md",
    "model",
    "ty",
    "fn",
    "am",
    "product",
    "manufacturer",
    "usb_mfg",
    "usb_mdl",
    "vendor",
];

// ---------------------------------------------------------------------------------------------
// DNS messages

#[cfg(test)]
const T_A: u16 = 1;
const T_PTR: u16 = 12;
const T_TXT: u16 = 16;
const T_SRV: u16 = 33;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rdata {
    Ptr(Vec<String>),
    Srv { port: u16, target: Vec<String> },
    Txt(Vec<Vec<u8>>),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    name: Vec<String>,
    data: Rdata,
}

fn labels(name: &str) -> Vec<&str> {
    name.split('.').filter(|l| !l.is_empty()).collect()
}

/// Encodes a PTR query (class IN, no QU bit: a legacy query is answered in unicast anyway).
pub fn mdns_query(id: u16, services: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + services.len() * 24);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&(services.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for s in services {
        for l in labels(s).into_iter().chain(["local"]) {
            let l = &l.as_bytes()[..l.len().min(63)];
            out.push(l.len() as u8);
            out.extend_from_slice(l);
        }
        out.push(0);
        out.extend_from_slice(&T_PTR.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
    }
    out
}

/// Reads a (possibly compressed) name at `pos`; returns its labels and the offset right after it.
fn read_name(buf: &[u8], mut pos: usize) -> Option<(Vec<String>, usize)> {
    let mut out = Vec::new();
    let mut end = None;
    let mut jumps = 0;
    let mut len = 0usize;
    loop {
        let b = *buf.get(pos)?;
        match b & 0xc0 {
            0x00 => {
                if b == 0 {
                    return Some((out, end.unwrap_or(pos + 1)));
                }
                let l = usize::from(b);
                let label = buf.get(pos + 1..pos + 1 + l)?;
                len += l + 1;
                if len > 255 {
                    return None;
                }
                out.push(String::from_utf8_lossy(label).into_owned());
                pos += 1 + l;
            }
            0xc0 => {
                let ptr = (usize::from(b & 0x3f) << 8) | usize::from(*buf.get(pos + 1)?);
                jumps += 1;
                if jumps > 32 || ptr >= buf.len() {
                    return None;
                }
                end.get_or_insert(pos + 2);
                pos = ptr;
            }
            _ => return None,
        }
    }
}

fn u16_at(buf: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]))
}

/// Parses the answer, authority and additional sections of a DNS response.
fn parse_message(buf: &[u8]) -> Option<Vec<Record>> {
    if buf.len() < 12 || buf[2] & 0x80 == 0 {
        return None;
    }
    let qd = u16_at(buf, 4)?;
    let rr =
        usize::from(u16_at(buf, 6)?) + usize::from(u16_at(buf, 8)?) + usize::from(u16_at(buf, 10)?);
    let mut pos = 12;
    for _ in 0..qd {
        let (_, next) = read_name(buf, pos)?;
        pos = next + 4;
    }
    let mut out = Vec::new();
    for _ in 0..rr.min(256) {
        let (name, next) = read_name(buf, pos)?;
        let rtype = u16_at(buf, next)?;
        let rdlen = usize::from(u16_at(buf, next + 8)?);
        let start = next + 10;
        let rdata = buf.get(start..start + rdlen)?;
        let data = match rtype {
            T_PTR => Rdata::Ptr(read_name(buf, start)?.0),
            T_SRV if rdlen >= 7 => Rdata::Srv {
                port: u16_at(buf, start + 4)?,
                target: read_name(buf, start + 6)?.0,
            },
            T_TXT => {
                let mut strings = Vec::new();
                let mut i = 0;
                while i < rdata.len() {
                    let l = usize::from(rdata[i]);
                    let Some(s) = rdata.get(i + 1..i + 1 + l) else {
                        break;
                    };
                    strings.push(s.to_vec());
                    i += 1 + l;
                }
                Rdata::Txt(strings)
            }
            _ => Rdata::Other,
        };
        out.push(Record { name, data });
        pos = start + rdlen;
    }
    Some(out)
}

fn eq_label(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// `_ipp._tcp.local` → `_ipp._tcp`.
fn service_type(name: &[String]) -> Option<String> {
    match name {
        [svc, proto, local]
            if svc.starts_with('_')
                && (eq_label(proto, "_tcp") || eq_label(proto, "_udp"))
                && eq_label(local, "local") =>
        {
            Some(format!(
                "{}.{}",
                svc.to_ascii_lowercase(),
                proto.to_ascii_lowercase()
            ))
        }
        _ => None,
    }
}

/// `Brother HL._ipp._tcp.local` → (`_ipp._tcp`, `Brother HL`).
fn instance_of(name: &[String]) -> Option<(String, String)> {
    if name.len() < 4 {
        return None;
    }
    let svc = service_type(&name[name.len() - 3..])?;
    Some((svc, name[..name.len() - 3].join(".")))
}

fn clean(v: &str) -> Option<String> {
    let v: String = v
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_VALUE)
        .collect();
    let v = v.trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// What one mDNS response tells about its sender: announced services and service types.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MdnsAnswer {
    /// (service type, instance) → whitelisted fields.
    pub services: BTreeMap<(String, String), BTreeMap<String, String>>,
    /// Types listed by `_services._dns-sd._udp.local`.
    pub types: Vec<String>,
}

pub fn parse_mdns(buf: &[u8]) -> Option<MdnsAnswer> {
    let records = parse_message(buf)?;
    let mut out = MdnsAnswer::default();
    for r in records {
        match &r.data {
            Rdata::Ptr(target) => {
                let enumeration = r.name.len() == 4
                    && eq_label(&r.name[0], "_services")
                    && eq_label(&r.name[1], "_dns-sd");
                if enumeration {
                    if let Some(t) = service_type(target) {
                        if !out.types.contains(&t) {
                            out.types.push(t);
                        }
                    }
                } else if service_type(&r.name).is_some()
                    && let Some(key) = instance_of(target)
                {
                    out.services.entry(key).or_default();
                }
            }
            Rdata::Srv { port, target } => {
                if let Some(key) = instance_of(&r.name) {
                    let f = out.services.entry(key).or_default();
                    f.insert("port".into(), port.to_string());
                    let host: Vec<&str> = target
                        .iter()
                        .map(String::as_str)
                        .filter(|l| !eq_label(l, "local"))
                        .collect();
                    if let Some(h) = clean(&host.join(".")) {
                        f.insert("host".into(), h);
                    }
                }
            }
            Rdata::Txt(strings) => {
                if let Some(key) = instance_of(&r.name) {
                    let f = out.services.entry(key).or_default();
                    for s in strings {
                        let s = String::from_utf8_lossy(s);
                        let Some((k, v)) = s.split_once('=') else {
                            continue;
                        };
                        let k = k.to_ascii_lowercase();
                        if TXT_KEYS.contains(&k.as_str())
                            && let Some(v) = clean(v)
                        {
                            f.insert(k, v);
                        }
                    }
                }
            }
            Rdata::Other => {}
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// SSDP

pub fn msearch() -> Vec<u8> {
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n".to_vec()
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SsdpReply {
    pub location: Option<String>,
    pub server: Option<String>,
    pub st: Option<String>,
    pub usn: Option<String>,
}

/// Parses a unicast answer to an M-SEARCH (`HTTP/1.1 200 OK` plus headers).
pub fn parse_ssdp(buf: &[u8]) -> Option<SsdpReply> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    let first = lines.next()?;
    if !first.starts_with("HTTP/1.") || !first.contains(" 200") {
        return None;
    }
    let mut r = SsdpReply::default();
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let v = clean(v);
        match k.trim().to_ascii_lowercase().as_str() {
            "location" => r.location = v,
            "server" => r.server = v,
            "st" => r.st = v,
            "usn" => r.usn = v,
            _ => {}
        }
    }
    Some(r)
}

/// `uuid:abcd::urn:…` → `abcd`.
fn usn_uuid(usn: &str) -> Option<&str> {
    let u = usn.strip_prefix("uuid:")?;
    let u = u.split("::").next()?;
    (!u.is_empty()).then_some(u)
}

/// Root device of a UPnP description.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Description {
    pub device_type: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
}

fn entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let n = name.strip_prefix('#')?;
            let code = match n.strip_prefix('x').or_else(|| n.strip_prefix('X')) {
                Some(h) => u32::from_str_radix(h, 16).ok()?,
                None => n.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

/// Reads the fields of `<root><device>` (embedded devices are ignored).
pub fn parse_description(xml: &str) -> Description {
    let mut reader = Reader::from_str(xml);
    let mut path: Vec<String> = Vec::new();
    let mut d = Description::default();
    let mut text = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                path.push(e.local_name().as_ref().to_string());
                text.clear();
            }
            Ok(Event::Text(t)) => text.push_str(&t.xml10_content()),
            Ok(Event::CData(t)) => text.push_str(&t.xml10_content()),
            Ok(Event::GeneralRef(r)) => {
                if let Some(c) = entity(&r) {
                    text.push(c);
                }
            }
            Ok(Event::End(_)) => {
                if path.len() == 3 && path[0] == "root" && path[1] == "device" {
                    let slot = match path[2].as_str() {
                        "deviceType" => Some(&mut d.device_type),
                        "friendlyName" => Some(&mut d.friendly_name),
                        "manufacturer" => Some(&mut d.manufacturer),
                        "modelName" => Some(&mut d.model_name),
                        "modelNumber" => Some(&mut d.model_number),
                        _ => None,
                    };
                    if let Some(slot) = slot
                        && slot.is_none()
                    {
                        *slot = clean(&text);
                    }
                }
                text.clear();
                path.pop();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    d
}

/// Device descriptions already fetched, by URL, with their fetch time.
#[derive(Default)]
pub struct DescCache(Mutex<HashMap<String, (i64, Option<Description>)>>);

impl DescCache {
    fn get(&self, url: &str, now: i64) -> Option<Option<Description>> {
        let map = self.0.lock().ok()?;
        map.get(url)
            .filter(|(ts, _)| now - ts < DESC_TTL)
            .map(|(_, d)| d.clone())
    }

    fn put(&self, url: String, now: i64, d: Option<Description>) {
        if let Ok(mut map) = self.0.lock() {
            map.retain(|_, (ts, _)| now - *ts < DESC_TTL);
            map.insert(url, (now, d));
        }
    }
}

/// The description URL, if it is plain HTTP on the answering device itself.
fn description_url(location: &str, ip: Ipv4Addr) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(location).ok()?;
    let same_host = url.host_str().and_then(|h| h.parse::<Ipv4Addr>().ok()) == Some(ip);
    (url.scheme() == "http" && same_host).then_some(url)
}

fn http_client() -> anyhow::Result<reqwest::Client> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    Ok(reqwest::Client::builder()
        .timeout(DESC_TIMEOUT)
        .connect_timeout(DESC_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(concat!("Constellation/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

async fn fetch_description(client: &reqwest::Client, url: reqwest::Url) -> Option<Description> {
    let mut resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = DESC_MAX.saturating_sub(buf.len());
        if room == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }
    Some(parse_description(&String::from_utf8_lossy(&buf)))
}

// ---------------------------------------------------------------------------------------------
// Network

fn multicast_socket(iface: Ipv4Addr, ttl: u32) -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_multicast_if_v4(&iface)?;
    s.set_multicast_ttl_v4(ttl)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::V4(SocketAddrV4::new(iface, 0)).into())?;
    UdpSocket::from_std(s.into())
}

/// Reads answers until `wait` has elapsed; only sources inside `scope` are kept.
async fn collect(sock: &UdpSocket, wait: Duration, scope: &[Ipv4Net]) -> Vec<(Ipv4Addr, Vec<u8>)> {
    let deadline = Instant::now() + wait;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 9000];
    while out.len() < MAX_PACKETS {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, SocketAddr::V4(from)))) => {
                if scope.iter().any(|s| s.contains(from.ip())) {
                    out.push((*from.ip(), buf[..n].to_vec()));
                }
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::debug!("announcement socket: {e}");
                break;
            }
            Err(_) => break,
        }
    }
    out
}

async fn mdns_on(iface: Ipv4Addr, scope: &[Ipv4Net]) -> Vec<AnnounceObs> {
    let sock = match multicast_socket(iface, 255) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("mDNS socket on {iface}: {e}");
            return Vec::new();
        }
    };
    let mut asked: HashSet<String> = SERVICES.iter().map(|s| s.to_string()).collect();
    let mut found: BTreeMap<(Ipv4Addr, String, String), BTreeMap<String, String>> = BTreeMap::new();
    let mut round: Vec<String> = SERVICES.iter().map(|s| s.to_string()).collect();
    for (id, wait) in [(0x4353u16, MDNS_WAIT), (0x4354, MDNS_WAIT_2)] {
        if round.is_empty() {
            break;
        }
        let names: Vec<&str> = round.iter().map(String::as_str).collect();
        if let Err(e) = sock.send_to(&mdns_query(id, &names), MDNS_GROUP).await {
            tracing::warn!("mDNS query on {iface}: {e}");
            break;
        }
        let mut next = Vec::new();
        for (ip, pkt) in collect(&sock, wait, scope).await {
            let Some(a) = parse_mdns(&pkt) else {
                continue;
            };
            for t in a.types {
                if asked.len() < SERVICES.len() + 24 && asked.insert(t.clone()) {
                    next.push(t);
                }
            }
            for ((svc, inst), fields) in a.services {
                found.entry((ip, svc, inst)).or_default().extend(fields);
            }
        }
        round = next;
    }
    found
        .into_iter()
        .map(|((ip, service, instance), fields)| AnnounceObs {
            ip,
            proto: AnnounceProto::Mdns,
            service,
            instance,
            fields,
        })
        .collect()
}

/// SSDP answers grouped by device: (ip, uuid) → (device types, location, server).
type SsdpDevices = BTreeMap<(Ipv4Addr, String), (Vec<String>, Option<String>, Option<String>)>;

async fn ssdp_on(iface: Ipv4Addr, scope: &[Ipv4Net]) -> SsdpDevices {
    let mut out = SsdpDevices::new();
    let sock = match multicast_socket(iface, 2) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("SSDP socket on {iface}: {e}");
            return out;
        }
    };
    // Sent twice: UDP, no retransmission.
    for _ in 0..2 {
        if let Err(e) = sock.send_to(&msearch(), SSDP_GROUP).await {
            tracing::warn!("SSDP search on {iface}: {e}");
            return out;
        }
    }
    for (ip, pkt) in collect(&sock, SSDP_WAIT, scope).await {
        let Some(r) = parse_ssdp(&pkt) else {
            continue;
        };
        let uuid = r
            .usn
            .as_deref()
            .and_then(usn_uuid)
            .unwrap_or("")
            .to_string();
        let e = out.entry((ip, uuid)).or_default();
        if let Some(st) = r.st
            && st.contains(":device:")
            && !e.0.contains(&st)
        {
            e.0.push(st);
        }
        if e.1.is_none() {
            e.1 = r.location;
        }
        if e.2.is_none() {
            e.2 = r.server;
        }
    }
    out
}

/// Interfaces that may send queries: those whose address or subnet lies in the scope.
pub fn query_ifaces(ifaces: &[(Ipv4Addr, u8)], scope: &[Ipv4Net]) -> Vec<Ipv4Addr> {
    ifaces
        .iter()
        .filter(|(ip, prefix)| {
            let net = Ipv4Net::new(*ip, *prefix).map(|n| n.trunc()).ok();
            scope
                .iter()
                .any(|s| s.contains(ip) || net.is_some_and(|n| n.contains(&s.network())))
        })
        .map(|(ip, _)| *ip)
        .collect()
}

/// Queries mDNS and SSDP on every interface of `ifaces` and returns what answered from `scope`.
pub async fn discover(
    ifaces: &[Ipv4Addr],
    scope: &[Ipv4Net],
    cache: &DescCache,
    now: i64,
) -> Vec<AnnounceObs> {
    let mdns = join_all(ifaces.iter().map(|i| mdns_on(*i, scope)));
    let ssdp = join_all(ifaces.iter().map(|i| ssdp_on(*i, scope)));
    let (mdns, ssdp) = tokio::join!(mdns, ssdp);
    let mut out: Vec<AnnounceObs> = mdns.into_iter().flatten().collect();

    let mut devices = SsdpDevices::new();
    for d in ssdp {
        devices.extend(d);
    }
    let client = match http_client() {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::warn!("cannot build the UPnP description client: {e}");
            None
        }
    };
    let mut fetched = 0;
    for ((ip, uuid), (types, location, server)) in devices {
        let mut desc = None;
        if let (Some(loc), Some(client)) = (location.as_deref(), client.as_ref())
            && let Some(url) = description_url(loc, ip)
        {
            desc = match cache.get(url.as_str(), now) {
                Some(d) => d,
                None if fetched < DESC_PER_PASS => {
                    fetched += 1;
                    let key = url.to_string();
                    let d = fetch_description(client, url).await;
                    cache.put(key, now, d.clone());
                    d
                }
                None => None,
            };
        }
        out.push(ssdp_obs(ip, uuid, &types, server, desc));
    }
    out
}

fn ssdp_obs(
    ip: Ipv4Addr,
    uuid: String,
    types: &[String],
    server: Option<String>,
    desc: Option<Description>,
) -> AnnounceObs {
    let desc = desc.unwrap_or_default();
    let service = desc
        .device_type
        .clone()
        .or_else(|| types.first().cloned())
        .unwrap_or_else(|| "upnp:rootdevice".into());
    let mut fields = BTreeMap::new();
    for (k, v) in [
        ("server", server),
        ("friendly_name", desc.friendly_name),
        ("manufacturer", desc.manufacturer),
        ("model_name", desc.model_name),
        ("model_number", desc.model_number),
    ] {
        if let Some(v) = v {
            fields.insert(k.to_string(), v);
        }
    }
    AnnounceObs {
        ip,
        proto: AnnounceProto::Ssdp,
        service,
        instance: uuid,
        fields,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a DNS response the way responders do, with name compression.
    struct Msg {
        buf: Vec<u8>,
        offsets: HashMap<String, u16>,
        count: u16,
    }

    impl Msg {
        fn new() -> Self {
            let mut buf = vec![0u8; 12];
            buf[2] = 0x84; // QR + AA
            Self {
                buf,
                offsets: HashMap::new(),
                count: 0,
            }
        }
        fn name(&mut self, name: &str) {
            let parts: Vec<&str> = name.split('.').collect();
            for i in 0..parts.len() {
                let suffix = parts[i..].join(".");
                if let Some(off) = self.offsets.get(&suffix) {
                    self.buf.extend_from_slice(&(0xc000 | off).to_be_bytes());
                    return;
                }
                self.offsets.insert(suffix, self.buf.len() as u16);
                self.buf.push(parts[i].len() as u8);
                self.buf.extend_from_slice(parts[i].as_bytes());
            }
            self.buf.push(0);
        }
        fn rr(&mut self, name: &str, t: u16, rdata: impl FnOnce(&mut Self)) {
            self.name(name);
            self.buf.extend_from_slice(&t.to_be_bytes());
            self.buf.extend_from_slice(&[0x80, 1, 0, 0, 0x11, 0x94]);
            let len_at = self.buf.len();
            self.buf.extend_from_slice(&[0, 0]);
            rdata(self);
            let len = (self.buf.len() - len_at - 2) as u16;
            self.buf[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
            self.count += 1;
        }
        fn finish(mut self) -> Vec<u8> {
            self.buf[7] = self.count as u8;
            self.buf
        }
    }

    fn printer_response() -> Vec<u8> {
        let inst = "Brother HL-L2350DW series._ipp._tcp.local";
        let mut m = Msg::new();
        m.rr("_ipp._tcp.local", T_PTR, |m| m.name(inst));
        m.rr(inst, T_SRV, |m| {
            m.buf.extend_from_slice(&[0, 0, 0, 0, 0x02, 0x77]);
            m.name("BRW1234.local");
        });
        m.rr(inst, T_TXT, |m| {
            for s in [
                "txtvers=1",
                "ty=Brother HL-L2350DW series",
                "product=(Brother HL-L2350DW series)",
                "adminurl=http://BRW1234.local./",
                "note=Bureau de Jean",
            ] {
                m.buf.push(s.len() as u8);
                m.buf.extend_from_slice(s.as_bytes());
            }
        });
        m.rr("BRW1234.local", T_A, |m| {
            m.buf.extend_from_slice(&[10, 0, 0, 20])
        });
        m.rr("_services._dns-sd._udp.local", T_PTR, |m| {
            m.name("_pdl-datastream._tcp.local")
        });
        m.rr("_services._dns-sd._udp.local", T_PTR, |m| {
            m.name("_uscan._tcp.local")
        });
        m.finish()
    }

    #[test]
    fn query_encodes_every_service() {
        let q = mdns_query(7, &["_ipp._tcp", "_hap._udp"]);
        assert_eq!(&q[..6], &[0, 7, 0, 0, 0, 2]);
        let mut pos = 12;
        let mut names = Vec::new();
        for _ in 0..2 {
            let (n, next) = read_name(&q, pos).unwrap();
            assert_eq!(u16_at(&q, next), Some(T_PTR));
            names.push(n.join("."));
            pos = next + 4;
        }
        assert_eq!(names, ["_ipp._tcp.local", "_hap._udp.local"]);
        assert_eq!(pos, q.len());
    }

    #[test]
    fn parses_a_compressed_printer_answer_and_keeps_whitelisted_keys_only() {
        let a = parse_mdns(&printer_response()).unwrap();
        assert_eq!(a.types, ["_pdl-datastream._tcp", "_uscan._tcp"]);
        let f = &a.services[&("_ipp._tcp".into(), "Brother HL-L2350DW series".into())];
        assert_eq!(f["port"], "631");
        assert_eq!(f["host"], "BRW1234");
        assert_eq!(f["ty"], "Brother HL-L2350DW series");
        assert_eq!(f["product"], "(Brother HL-L2350DW series)");
        assert!(!f.contains_key("note"), "free text is never kept");
        assert!(!f.contains_key("adminurl"));
        assert_eq!(a.services.len(), 1);
    }

    #[test]
    fn device_info_txt_gives_the_model() {
        let mut m = Msg::new();
        m.rr("MacBook-Air._device-info._tcp.local", T_TXT, |m| {
            let s = "model=Mac14,2";
            m.buf.push(s.len() as u8);
            m.buf.extend_from_slice(s.as_bytes());
        });
        let a = parse_mdns(&m.finish()).unwrap();
        let f = &a.services[&("_device-info._tcp".into(), "MacBook-Air".into())];
        assert_eq!(f["model"], "Mac14,2");
    }

    #[test]
    fn rejects_queries_loops_and_truncation() {
        // A query (QR clear) is not an answer.
        assert!(parse_mdns(&mdns_query(1, &["_ipp._tcp"])).is_none());
        // A compression pointer to itself.
        let mut m = vec![0u8, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        m.extend_from_slice(&[0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(parse_mdns(&m).is_none());
        // Truncated record.
        let full = printer_response();
        assert!(parse_mdns(&full[..full.len() - 3]).is_none());
        assert!(parse_mdns(&[]).is_none());
    }

    #[test]
    fn parses_ssdp_answers() {
        let r = parse_ssdp(
            b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLocation: http://10.0.0.1:49000/igd.xml\r\nSERVER: Linux UPnP/1.0 FRITZ!Box 7590\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:75802409-bccb-40e7-8e6c-3431C4AA0001::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.location.as_deref(), Some("http://10.0.0.1:49000/igd.xml"));
        assert_eq!(r.server.as_deref(), Some("Linux UPnP/1.0 FRITZ!Box 7590"));
        assert_eq!(
            usn_uuid(r.usn.as_deref().unwrap()),
            Some("75802409-bccb-40e7-8e6c-3431C4AA0001")
        );
        assert!(parse_ssdp(b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\n\r\n").is_none());
        assert!(parse_ssdp(b"M-SEARCH * HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn descriptions_come_only_from_the_answering_device_over_http() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        assert!(description_url("http://10.0.0.1:49000/igd.xml", ip).is_some());
        assert!(description_url("http://10.0.0.2:49000/igd.xml", ip).is_none());
        assert!(description_url("https://10.0.0.1/igd.xml", ip).is_none());
        assert!(description_url("http://fritz.box/igd.xml", ip).is_none());
        assert!(description_url("file:///etc/passwd", ip).is_none());
    }

    #[test]
    fn parses_the_root_device_only() {
        let xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>FRITZ!Box 7590 &amp; Co</friendlyName>
    <manufacturer>AVM Berlin</manufacturer>
    <modelName>FRITZ!Box 7590</modelName>
    <modelNumber>avm</modelNumber>
    <deviceList><device>
      <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
      <friendlyName>WANDevice - FRITZ!Box 7590</friendlyName>
    </device></deviceList>
  </device>
</root>"#;
        let d = parse_description(xml);
        assert_eq!(
            d.device_type.as_deref(),
            Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1")
        );
        assert_eq!(d.friendly_name.as_deref(), Some("FRITZ!Box 7590 & Co"));
        assert_eq!(d.manufacturer.as_deref(), Some("AVM Berlin"));
        assert_eq!(d.model_name.as_deref(), Some("FRITZ!Box 7590"));
        assert_eq!(parse_description("<root><device>"), Description::default());
    }

    #[test]
    fn only_interfaces_in_scope_send_queries() {
        let ifaces = [
            (Ipv4Addr::new(10, 10, 20, 5), 24),
            (Ipv4Addr::new(192, 168, 1, 5), 24),
        ];
        let scope: Vec<Ipv4Net> = vec!["10.10.20.0/24".parse().unwrap()];
        assert_eq!(
            query_ifaces(&ifaces, &scope),
            [Ipv4Addr::new(10, 10, 20, 5)]
        );
        // A manual scope narrower than the interface subnet still counts.
        let scope: Vec<Ipv4Net> = vec!["192.168.1.128/25".parse().unwrap()];
        assert_eq!(
            query_ifaces(&ifaces, &scope),
            [Ipv4Addr::new(192, 168, 1, 5)]
        );
    }

    #[test]
    fn ssdp_observation_prefers_the_description() {
        let o = ssdp_obs(
            Ipv4Addr::new(10, 0, 0, 1),
            "u1".into(),
            &["urn:x:device:Basic:1".into()],
            Some("Linux UPnP/1.0".into()),
            Some(Description {
                device_type: Some("urn:schemas-upnp-org:device:MediaRenderer:1".into()),
                friendly_name: Some("TV salon".into()),
                ..Default::default()
            }),
        );
        assert_eq!(o.service, "urn:schemas-upnp-org:device:MediaRenderer:1");
        assert_eq!(o.fields["friendly_name"], "TV salon");
        assert_eq!(o.fields["server"], "Linux UPnP/1.0");
        let bare = ssdp_obs(Ipv4Addr::new(10, 0, 0, 1), String::new(), &[], None, None);
        assert_eq!(bare.service, "upnp:rootdevice");
        assert!(bare.fields.is_empty());
    }

    /// End to end over the loopback: a fake responder answers a real query on a real socket.
    #[tokio::test]
    async fn collects_answers_from_scope_only() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = client.local_addr().unwrap();
        responder.send_to(&printer_response(), to).await.unwrap();
        let inside: Vec<Ipv4Net> = vec!["127.0.0.0/8".parse().unwrap()];
        let got = collect(&client, Duration::from_millis(300), &inside).await;
        assert_eq!(got.len(), 1);
        assert!(parse_mdns(&got[0].1).is_some());
        responder.send_to(&printer_response(), to).await.unwrap();
        let outside: Vec<Ipv4Net> = vec!["10.0.0.0/8".parse().unwrap()];
        assert!(
            collect(&client, Duration::from_millis(300), &outside)
                .await
                .is_empty()
        );
    }
}
