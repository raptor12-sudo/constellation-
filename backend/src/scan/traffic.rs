//! Passive traffic capture with tcpdump (opt-in, `TRAFFIC_CAPTURE`).
//!
//! tcpdump writes pcap to stdout (`-w -`) with a short snap length: only the link, IPv4 and
//! TCP/UDP headers are decoded here, payloads are never read or kept. Statistics live in
//! memory (bounded) and are lost on restart: nothing about traffic is written to disk.
//!
//! On a switched network a host only sees its own traffic plus broadcast and multicast,
//! unless it is the router or sits on a mirrored (SPAN) port. The UI says so.

use std::{
    collections::{HashMap, VecDeque},
    net::Ipv4Addr,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::Serialize;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Command,
    task::JoinHandle,
};

/// Link, IPv4 (up to 60 bytes) and the first 4 bytes of TCP/UDP: never the payload.
const SNAPLEN: &str = "96";
const MAX_FLOWS: usize = 4096;
const MAX_HOSTS: usize = 2048;
const RECENT: usize = 200;
const TIMELINE_MIN: usize = 60;

// ---------------------------------------------------------------- decoding

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Packet {
    /// Milliseconds since the Unix epoch.
    pub ts: i64,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    /// IPv4 total length (bytes on the wire above the link layer).
    pub len: u32,
}

pub fn proto_name(p: u8) -> &'static str {
    match p {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        47 => "GRE",
        50 => "ESP",
        89 => "OSPF",
        112 => "VRRP",
        _ => "Autre",
    }
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Decodes the IPv4 header (and ports) of one captured frame. `None` for anything else.
pub fn decode(linktype: u32, frame: &[u8], ts: i64) -> Option<Packet> {
    let ip_at = match linktype {
        // Ethernet, with up to two VLAN tags.
        1 => {
            let mut at = 12;
            let mut et = be16(frame, at)?;
            while et == 0x8100 || et == 0x88a8 {
                at += 4;
                et = be16(frame, at)?;
            }
            (et == 0x0800).then_some(at + 2)?
        }
        // Linux cooked v1 (`-i any` on older tcpdump).
        113 => (be16(frame, 14)? == 0x0800).then_some(16)?,
        // Linux cooked v2.
        276 => (be16(frame, 0)? == 0x0800).then_some(20)?,
        // Raw IP.
        12 | 101 => 0,
        _ => return None,
    };
    let ip = frame.get(ip_at..)?;
    if ip.first()? >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 {
        return None;
    }
    let len = u32::from(be16(ip, 2)?);
    let proto = *ip.get(9)?;
    let src = Ipv4Addr::new(*ip.get(12)?, ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(*ip.get(16)?, ip[17], ip[18], ip[19]);
    let frag_offset = be16(ip, 6)? & 0x1fff;
    let (sport, dport) = if (proto == 6 || proto == 17) && frag_offset == 0 {
        (be16(ip, ihl), be16(ip, ihl + 2))
    } else {
        (None, None)
    };
    Some(Packet {
        ts,
        src,
        dst,
        proto,
        sport,
        dport,
        len,
    })
}

/// Incremental reader of a pcap stream (classic format, either byte order).
#[derive(Default)]
pub struct PcapStream {
    buf: Vec<u8>,
    header: Option<(bool, bool, u32)>, // (little endian, nanosecond timestamps, linktype)
}

impl PcapStream {
    /// Adds bytes and returns the packets now complete. `Err` on a stream that is not pcap.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Packet>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut at = 0;
        if self.header.is_none() {
            if self.buf.len() < 24 {
                return Ok(out);
            }
            let magic = [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
            let (le, ns) = match magic {
                [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
                [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
                [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
                [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
                _ => return Err("flux pcap invalide".into()),
            };
            let lt = [self.buf[20], self.buf[21], self.buf[22], self.buf[23]];
            let lt = if le {
                u32::from_le_bytes(lt)
            } else {
                u32::from_be_bytes(lt)
            };
            self.header = Some((le, ns, lt & 0x0fff_ffff));
            at = 24;
        }
        let Some((le, ns, lt)) = self.header else {
            return Ok(out);
        };
        let rd = |b: &[u8], i: usize| -> u32 {
            let x = [b[i], b[i + 1], b[i + 2], b[i + 3]];
            if le {
                u32::from_le_bytes(x)
            } else {
                u32::from_be_bytes(x)
            }
        };
        while self.buf.len() >= at + 16 {
            let sec = i64::from(rd(&self.buf, at));
            let frac = i64::from(rd(&self.buf, at + 4));
            let incl = rd(&self.buf, at + 8) as usize;
            if incl > 262_144 {
                return Err("enregistrement pcap invalide".into());
            }
            if self.buf.len() < at + 16 + incl {
                break;
            }
            let ms = sec * 1000 + if ns { frac / 1_000_000 } else { frac / 1000 };
            if let Some(p) = decode(lt, &self.buf[at + 16..at + 16 + incl], ms) {
                out.push(p);
            }
            at += 16 + incl;
        }
        self.buf.drain(..at);
        Ok(out)
    }
}

// ---------------------------------------------------------------- statistics

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    client: Ipv4Addr,
    server: Ipv4Addr,
    proto: u8,
    port: Option<u16>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Counter {
    packets: u64,
    bytes: u64,
}

impl Counter {
    fn add(&mut self, len: u32) {
        self.packets += 1;
        self.bytes += u64::from(len);
    }
}

#[derive(Debug, Clone, Copy)]
struct FlowStat {
    c: Counter,
    first: i64,
    last: i64,
}

#[derive(Debug, Default)]
struct HostStat {
    sent: Counter,
    received: Counter,
}

#[derive(Default)]
struct Stats {
    since: i64,
    total: Counter,
    local: Counter,
    protocols: HashMap<u8, Counter>,
    services: HashMap<(u8, u16), Counter>,
    hosts: HashMap<Ipv4Addr, HostStat>,
    flows: HashMap<FlowKey, FlowStat>,
    /// (minute start in ms, counter)
    timeline: VecDeque<(i64, Counter)>,
    recent: VecDeque<Packet>,
}

/// Puts the server side last: the well-known (lower) port is the service.
fn flow_key(p: &Packet) -> FlowKey {
    match (p.sport, p.dport) {
        (Some(s), Some(d)) if s < d => FlowKey {
            client: p.dst,
            server: p.src,
            proto: p.proto,
            port: Some(s),
        },
        (_, d) => FlowKey {
            client: p.src,
            server: p.dst,
            proto: p.proto,
            port: d,
        },
    }
}

pub fn is_local(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
}

impl Stats {
    fn add(&mut self, p: &Packet) {
        if self.since == 0 {
            self.since = p.ts;
        }
        self.total.add(p.len);
        if is_local(p.src) && is_local(p.dst) {
            self.local.add(p.len);
        }
        self.protocols.entry(p.proto).or_default().add(p.len);
        let k = flow_key(p);
        if let Some(port) = k.port {
            self.services.entry((p.proto, port)).or_default().add(p.len);
        }
        if self.hosts.len() < MAX_HOSTS || self.hosts.contains_key(&p.src) {
            self.hosts.entry(p.src).or_default().sent.add(p.len);
        }
        if self.hosts.len() < MAX_HOSTS || self.hosts.contains_key(&p.dst) {
            self.hosts.entry(p.dst).or_default().received.add(p.len);
        }
        let f = self.flows.entry(k).or_insert(FlowStat {
            c: Counter::default(),
            first: p.ts,
            last: p.ts,
        });
        f.c.add(p.len);
        f.last = p.ts;
        if self.flows.len() > MAX_FLOWS {
            // Forget the quietest quarter.
            let mut by_last: Vec<(FlowKey, i64)> =
                self.flows.iter().map(|(k, f)| (*k, f.last)).collect();
            by_last.sort_unstable_by_key(|x| x.1);
            for (k, _) in by_last.into_iter().take(MAX_FLOWS / 4) {
                self.flows.remove(&k);
            }
        }
        let minute = p.ts - p.ts.rem_euclid(60_000);
        match self.timeline.back_mut() {
            Some((m, c)) if *m == minute => c.add(p.len),
            Some((m, _)) if *m > minute => {}
            _ => {
                let mut c = Counter::default();
                c.add(p.len);
                self.timeline.push_back((minute, c));
                while self.timeline.len() > TIMELINE_MIN {
                    self.timeline.pop_front();
                }
            }
        }
        self.recent.push_back(*p);
        while self.recent.len() > RECENT {
            self.recent.pop_front();
        }
    }
}

// ---------------------------------------------------------------- report

#[derive(Debug, Clone, Serialize)]
pub struct Count {
    pub packets: u64,
    pub bytes: u64,
}

impl From<Counter> for Count {
    fn from(c: Counter) -> Self {
        Self {
            packets: c.packets,
            bytes: c.bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtoRow {
    pub name: &'static str,
    pub number: u8,
    #[serde(flatten)]
    pub count: Count,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceRow {
    pub proto: &'static str,
    pub port: u16,
    #[serde(flatten)]
    pub count: Count,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostRow {
    pub ip: Ipv4Addr,
    pub local: bool,
    pub sent: Count,
    pub received: Count,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowRow {
    pub client: Ipv4Addr,
    pub server: Ipv4Addr,
    pub proto: &'static str,
    pub port: Option<u16>,
    pub external: bool,
    #[serde(flatten)]
    pub count: Count,
    pub first: i64,
    pub last: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketRow {
    pub ts: i64,
    pub src: Ipv4Addr,
    pub sport: Option<u16>,
    pub dst: Ipv4Addr,
    pub dport: Option<u16>,
    pub proto: &'static str,
    pub len: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub running: bool,
    pub iface: Option<String>,
    pub error: Option<String>,
    pub demo: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub status: Status,
    /// First packet seen (ms), 0 when none.
    pub since: i64,
    pub total: Count,
    /// Traffic whose both ends are local addresses.
    pub local: Count,
    pub protocols: Vec<ProtoRow>,
    pub services: Vec<ServiceRow>,
    pub hosts: Vec<HostRow>,
    pub flows: Vec<FlowRow>,
    /// `[minute start (ms), packets, bytes]`
    pub timeline: Vec<(i64, u64, u64)>,
    /// Newest first.
    pub recent: Vec<PacketRow>,
}

fn report(s: &Stats, status: Status) -> Report {
    let mut protocols: Vec<ProtoRow> = s
        .protocols
        .iter()
        .map(|(n, c)| ProtoRow {
            name: proto_name(*n),
            number: *n,
            count: (*c).into(),
        })
        .collect();
    protocols.sort_by_key(|r| std::cmp::Reverse(r.count.bytes));
    let mut services: Vec<ServiceRow> = s
        .services
        .iter()
        .map(|((p, port), c)| ServiceRow {
            proto: proto_name(*p),
            port: *port,
            count: (*c).into(),
        })
        .collect();
    services.sort_by_key(|r| std::cmp::Reverse(r.count.bytes));
    services.truncate(40);
    let mut hosts: Vec<HostRow> = s
        .hosts
        .iter()
        .map(|(ip, h)| HostRow {
            ip: *ip,
            local: is_local(*ip),
            sent: h.sent.into(),
            received: h.received.into(),
        })
        .collect();
    hosts.sort_by_key(|h| std::cmp::Reverse(h.sent.bytes + h.received.bytes));
    hosts.truncate(50);
    let mut flows: Vec<FlowRow> = s
        .flows
        .iter()
        .map(|(k, f)| FlowRow {
            client: k.client,
            server: k.server,
            proto: proto_name(k.proto),
            port: k.port,
            external: !is_local(k.client) || !is_local(k.server),
            count: f.c.into(),
            first: f.first,
            last: f.last,
        })
        .collect();
    flows.sort_by_key(|r| std::cmp::Reverse(r.count.bytes));
    flows.truncate(150);
    Report {
        status,
        since: s.since,
        total: s.total.into(),
        local: s.local.into(),
        protocols,
        services,
        hosts,
        flows,
        timeline: s
            .timeline
            .iter()
            .map(|(m, c)| (*m, c.packets, c.bytes))
            .collect(),
        recent: s
            .recent
            .iter()
            .rev()
            .take(100)
            .map(|p| PacketRow {
                ts: p.ts,
                src: p.src,
                sport: p.sport,
                dst: p.dst,
                dport: p.dport,
                proto: proto_name(p.proto),
                len: p.len,
            })
            .collect(),
    }
}

// ---------------------------------------------------------------- capture task

/// What to capture: a real interface through tcpdump, or simulated demo traffic.
#[derive(Debug, Clone)]
pub enum Source {
    Tcpdump {
        iface: String,
    },
    Demo {
        hosts: Vec<Ipv4Addr>,
        gateway: Ipv4Addr,
    },
}

#[derive(Default)]
pub struct Traffic {
    stats: Arc<Mutex<Stats>>,
    status: Arc<Mutex<Status>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

/// Interface names go to tcpdump as one argument; refuse anything that could read as an option.
pub fn valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':'))
}

pub fn tcpdump_args(iface: &str) -> Vec<String> {
    // -n: no DNS lookups (no outbound traffic), -U: flush each packet, `ip`: IPv4 only.
    ["-i", iface, "-n", "-s", SNAPLEN, "-U", "-w", "-", "ip"]
        .map(String::from)
        .to_vec()
}

impl Traffic {
    pub fn running(&self) -> bool {
        self.task
            .lock()
            .map(|t| t.as_ref().is_some_and(|h| !h.is_finished()))
            .unwrap_or(false)
    }

    pub fn report(&self, enabled: bool) -> Report {
        let mut status = self.status.lock().map(|s| s.clone()).unwrap_or_default();
        status.enabled = enabled;
        status.running = self.running();
        match self.stats.lock() {
            Ok(s) => report(&s, status),
            Err(_) => report(&Stats::default(), status),
        }
    }

    pub fn reset(&self) {
        if let Ok(mut s) = self.stats.lock() {
            *s = Stats::default();
        }
    }

    pub fn stop(&self) {
        if let Ok(mut t) = self.task.lock() {
            if let Some(h) = t.take() {
                // Dropping the future kills tcpdump (`kill_on_drop`).
                h.abort();
            }
        }
        if let Ok(mut s) = self.status.lock() {
            s.running = false;
        }
    }

    /// Starts the capture unless it already runs.
    pub fn start(&self, source: Source) {
        if self.running() {
            return;
        }
        let stats = self.stats.clone();
        let status = self.status.clone();
        if let Ok(mut s) = status.lock() {
            *s = Status {
                running: true,
                demo: matches!(source, Source::Demo { .. }),
                iface: match &source {
                    Source::Tcpdump { iface } => Some(iface.clone()),
                    Source::Demo { .. } => Some("demo0".into()),
                },
                ..Status::default()
            };
        }
        let handle = tokio::spawn(async move {
            let res = match source {
                Source::Tcpdump { iface } => capture(&iface, &stats).await,
                Source::Demo { hosts, gateway } => {
                    simulate(&hosts, gateway, &stats).await;
                    Ok(())
                }
            };
            if let Ok(mut s) = status.lock() {
                s.running = false;
                if let Err(e) = res {
                    tracing::warn!("traffic capture stopped: {e}");
                    s.error = Some(e);
                }
            }
        });
        if let Ok(mut t) = self.task.lock() {
            *t = Some(handle);
        }
    }
}

async fn capture(iface: &str, stats: &Mutex<Stats>) -> Result<(), String> {
    if !valid_iface(iface) {
        return Err(format!("interface invalide : {iface:?}"));
    }
    let mut child = Command::new("tcpdump")
        .args(tcpdump_args(iface))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                "tcpdump introuvable : installez-le (apt install tcpdump)".to_string()
            }
            _ => format!("tcpdump n’a pas démarré : {e}"),
        })?;
    let mut out = child.stdout.take().ok_or("tcpdump : pas de sortie")?;
    // tcpdump prints a banner and its errors on stderr: keep the last line for the UI.
    let last_err = Arc::new(Mutex::new(String::new()));
    if let Some(err) = child.stderr.take() {
        let last = last_err.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                tracing::debug!("tcpdump: {l}");
                if let Ok(mut s) = last.lock() {
                    *s = l;
                }
            }
        });
    }
    let mut pcap = PcapStream::default();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = out.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let packets = pcap.push(&buf[..n])?;
        if let Ok(mut s) = stats.lock() {
            for p in &packets {
                s.add(p);
            }
        }
    }
    let status = child.wait().await.map_err(|e| e.to_string())?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let msg = last_err.lock().map(|s| s.clone()).unwrap_or_default();
    Err(if msg.is_empty() {
        format!("tcpdump s’est arrêté ({status})")
    } else {
        format!("tcpdump : {msg}")
    })
}

/// Demo traffic: plausible flows between the simulated hosts and a few Internet services.
async fn simulate(hosts: &[Ipv4Addr], gateway: Ipv4Addr, stats: &Mutex<Stats>) {
    const SERVICES: &[(u8, u16, u32)] = &[
        (6, 443, 1200),
        (6, 80, 600),
        (17, 53, 90),
        (6, 22, 180),
        (6, 445, 1400),
        (17, 1900, 300),
        (17, 5353, 200),
        (6, 8080, 900),
        (6, 1883, 120),
        (17, 123, 76),
    ];
    const OUTSIDE: &[Ipv4Addr] = &[
        Ipv4Addr::new(140, 82, 121, 4),
        Ipv4Addr::new(151, 101, 1, 69),
        Ipv4Addr::new(9, 9, 9, 9),
        Ipv4Addr::new(104, 16, 132, 229),
    ];
    if hosts.is_empty() {
        return;
    }
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n.max(1) as u64) as usize
    };
    let mut tick = tokio::time::interval(Duration::from_millis(400));
    loop {
        tick.tick().await;
        let now = crate::store::now() * 1000 + (rnd(1000) as i64);
        let mut batch = Vec::new();
        for _ in 0..(4 + rnd(10)) {
            let (proto, port, size) = SERVICES[rnd(SERVICES.len())];
            let client = hosts[rnd(hosts.len())];
            let server = match port {
                443 | 80 | 123 => OUTSIDE[rnd(OUTSIDE.len())],
                53 => gateway,
                1900 => Ipv4Addr::new(239, 255, 255, 250),
                5353 => Ipv4Addr::new(224, 0, 0, 251),
                _ => hosts[rnd(hosts.len())],
            };
            if client == server {
                continue;
            }
            let eph = 40_000 + rnd(20_000) as u16;
            let len = 40 + rnd(size as usize) as u32;
            batch.push(Packet {
                ts: now,
                src: client,
                dst: server,
                proto,
                sport: Some(eph),
                dport: Some(port),
                len,
            });
            // Replies for unicast services.
            if !server.is_multicast() {
                batch.push(Packet {
                    ts: now,
                    src: server,
                    dst: client,
                    proto,
                    sport: Some(port),
                    dport: Some(eph),
                    len: len * (1 + rnd(4) as u32),
                });
            }
        }
        if let Ok(mut s) = stats.lock() {
            for p in &batch {
                s.add(p);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ethernet + IPv4 + TCP header of one SYN 10.0.0.2:51000 -> 10.0.0.1:22.
    fn frame() -> Vec<u8> {
        let mut f = vec![0u8; 14];
        f[12] = 0x08;
        let mut ip = vec![
            0x45, 0, 0, 60, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
        ];
        ip.extend_from_slice(&51000u16.to_be_bytes());
        ip.extend_from_slice(&22u16.to_be_bytes());
        f.extend(ip);
        f
    }

    #[test]
    fn decodes_ethernet_ipv4_tcp() {
        let p = decode(1, &frame(), 5).unwrap();
        assert_eq!(p.src, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(p.dst, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(
            (p.proto, p.sport, p.dport, p.len),
            (6, Some(51000), Some(22), 60)
        );
        // ARP is ignored.
        let mut arp = frame();
        arp[12] = 0x08;
        arp[13] = 0x06;
        assert!(decode(1, &arp, 0).is_none());
    }

    #[test]
    fn reads_a_pcap_stream_in_pieces() {
        let f = frame();
        let mut s = Vec::new();
        s.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
        s.extend_from_slice(&[0; 8]);
        s.extend_from_slice(&96u32.to_le_bytes());
        s.extend_from_slice(&1u32.to_le_bytes());
        for _ in 0..2 {
            s.extend_from_slice(&1_700_000_000u32.to_le_bytes());
            s.extend_from_slice(&250_000u32.to_le_bytes());
            s.extend_from_slice(&(f.len() as u32).to_le_bytes());
            s.extend_from_slice(&(f.len() as u32).to_le_bytes());
            s.extend_from_slice(&f);
        }
        let mut r = PcapStream::default();
        let mut got = Vec::new();
        for chunk in s.chunks(7) {
            got.extend(r.push(chunk).unwrap());
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].ts, 1_700_000_000_250);
        assert!(PcapStream::default().push(&[0u8; 24]).is_err());
    }

    #[test]
    fn flows_put_the_service_port_on_the_server() {
        let mut s = Stats::default();
        let p = decode(1, &frame(), 1).unwrap();
        let reply = Packet {
            src: p.dst,
            dst: p.src,
            sport: p.dport,
            dport: p.sport,
            ..p
        };
        s.add(&p);
        s.add(&reply);
        let r = report(&s, Status::default());
        assert_eq!(r.flows.len(), 1);
        assert_eq!(r.flows[0].server, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(r.flows[0].port, Some(22));
        assert_eq!(r.flows[0].count.packets, 2);
        assert_eq!(r.services[0].port, 22);
        assert_eq!(r.total.bytes, 120);
        assert_eq!(r.local.bytes, 120);
    }

    #[test]
    fn interface_names_are_checked() {
        assert!(valid_iface("eth0"));
        assert!(valid_iface("any"));
        assert!(!valid_iface("-w"));
        assert!(!valid_iface("eth0 ; rm"));
        assert_eq!(tcpdump_args("eth0")[1], "eth0");
    }
}
