//! Listening sockets of this machine, from `/proc/net/{tcp,tcp6,udp,udp6}`, with the process that
//! owns each one (`/proc/<pid>/fd` → `socket:[inode]`, `/proc/<pid>/comm`).
//!
//! Only the network namespace Constellation runs in is visible: run it on the host or with
//! `network_mode: host`. Process names need the right to read other processes' `fd` (root or
//! `CAP_SYS_PTRACE`) and, in a container, `pid: host`; without them sockets are listed without a
//! process. Nothing but the process name (`comm`) and pid is read.

use std::{
    collections::{BTreeMap, HashMap},
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

use serde::{Deserialize, Serialize};

/// At most this many sockets are kept (a busy host has many UDP sockets).
const MAX_LISTENERS: usize = 1024;

/// One listening port: every address and family it is bound on, merged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    pub proto: String,
    pub port: u16,
    /// Bound addresses (`0.0.0.0`, `::`, `127.0.0.1`…).
    pub addrs: Vec<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    /// Bound on loopback only: not reachable from the network.
    pub local_only: bool,
}

/// A raw socket line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub proto: &'static str,
    pub addr: String,
    pub port: u16,
    pub inode: u64,
    pub loopback: bool,
}

fn ipv4(hex: &str) -> Option<Ipv4Addr> {
    // Four bytes in host (little-endian on every target we support) order.
    let v = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(v.to_le_bytes()))
}

fn ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for w in 0..4 {
        let v = u32::from_str_radix(hex.get(w * 8..w * 8 + 8)?, 16).ok()?;
        b[w * 4..w * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    Some(Ipv6Addr::from(b))
}

/// Parses one `/proc/net/*` table. TCP: sockets in LISTEN (0A). UDP: unconnected sockets (07)
/// with no remote address.
pub fn parse_table(text: &str, proto: &'static str, v6: bool) -> Vec<Socket> {
    let tcp = proto == "tcp";
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (local, remote, st, inode) = (f.get(1)?, f.get(2)?, f.get(3)?, f.get(9)?);
            if tcp && *st != "0A" {
                return None;
            }
            if !tcp && (*st != "07" || !remote.split(':').next()?.chars().all(|c| c == '0')) {
                return None;
            }
            let (a, p) = local.split_once(':')?;
            let port = u16::from_str_radix(p, 16).ok()?;
            let inode = inode.parse().ok()?;
            let (addr, loopback) = if v6 {
                let ip = ipv6(a)?;
                let lo = ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
                (ip.to_string(), lo)
            } else {
                let ip = ipv4(a)?;
                (ip.to_string(), ip.is_loopback())
            };
            (port != 0).then_some(Socket {
                proto,
                addr,
                port,
                inode,
                loopback,
            })
        })
        .collect()
}

/// `inode → (pid, comm)` for every socket the processes under `proc` hold.
fn socket_owners(proc: &Path) -> HashMap<u64, (u32, String)> {
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir(proc) else {
        return out;
    };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        let mut comm: Option<String> = None;
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = target
                .to_str()
                .and_then(|t| t.strip_prefix("socket:["))
                .and_then(|t| t.strip_suffix(']'))
                .and_then(|t| t.parse::<u64>().ok())
            else {
                continue;
            };
            let name = comm.get_or_insert_with(|| {
                std::fs::read_to_string(e.path().join("comm"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            });
            out.entry(inode).or_insert((pid, name.clone()));
        }
    }
    out
}

/// Merges sockets into one entry per (proto, port, process).
pub fn merge(sockets: Vec<Socket>, owners: &HashMap<u64, (u32, String)>) -> Vec<Listener> {
    let mut by: BTreeMap<(String, u16, Option<u32>), Listener> = BTreeMap::new();
    for s in sockets {
        let owner = owners.get(&s.inode).filter(|(_, c)| !c.is_empty());
        let pid = owner.map(|(p, _)| *p);
        let l = by
            .entry((s.proto.to_string(), s.port, pid))
            .or_insert_with(|| Listener {
                proto: s.proto.to_string(),
                port: s.port,
                addrs: Vec::new(),
                process: owner.map(|(_, c)| c.clone()),
                pid,
                local_only: true,
            });
        if !l.addrs.contains(&s.addr) {
            l.addrs.push(s.addr);
        }
        l.local_only &= s.loopback;
    }
    let mut out: Vec<Listener> = by.into_values().collect();
    for l in &mut out {
        l.addrs.sort();
    }
    out.sort_by(|a, b| (a.port, &a.proto).cmp(&(b.port, &b.proto)));
    out.truncate(MAX_LISTENERS);
    out
}

/// Reads the listening sockets of this machine (blocking: call from `spawn_blocking`).
pub fn collect() -> Vec<Listener> {
    let root = Path::new("/proc");
    let mut sockets = Vec::new();
    for (file, proto, v6) in [
        ("tcp", "tcp", false),
        ("tcp6", "tcp", true),
        ("udp", "udp", false),
        ("udp6", "udp", true),
    ] {
        if let Ok(t) = std::fs::read_to_string(root.join("net").join(file)) {
            sockets.extend(parse_table(&t, proto, v6));
        }
    }
    let owners = socket_owners(root);
    merge(sockets, &owners)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1002 1 0 100 0 0 10 0
   2: 0500A8C0:0016 0A00A8C0:D431 01 00000000:00000000 02:000A7B2E 00000000     0        0 1003 4 0 20 4 30 10 -1
";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1 0 100 0 0 10 0
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1005 1 0 100 0 0 10 0
";
    const UDP: &str = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  1: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   104        0 1006 2 0 0
  2: 0500A8C0:A2F1 0100A8C0:0035 01 00000000:00000000 00:00000000 00000000     0        0 1007 2 0 0
";

    #[test]
    fn parses_listening_sockets_only() {
        let t = parse_table(TCP, "tcp", false);
        assert_eq!(t.len(), 2, "established connection skipped");
        assert_eq!((t[0].addr.as_str(), t[0].port), ("0.0.0.0", 8080));
        assert_eq!(
            (t[1].addr.as_str(), t[1].port, t[1].loopback),
            ("127.0.0.1", 5432, true)
        );
        let t6 = parse_table(TCP6, "tcp", true);
        assert_eq!((t6[0].addr.as_str(), t6[0].port), ("::", 8080));
        assert_eq!(
            (t6[1].addr.as_str(), t6[1].port, t6[1].loopback),
            ("::1", 631, true)
        );
        let u = parse_table(UDP, "udp", false);
        assert_eq!(u.len(), 1, "connected UDP socket skipped");
        assert_eq!(u[0].port, 5353);
    }

    #[test]
    fn merges_families_and_marks_loopback_only() {
        let mut s = parse_table(TCP, "tcp", false);
        s.extend(parse_table(TCP6, "tcp", true));
        let owners = HashMap::from([
            (1001, (10, "constellation".to_string())),
            (1004, (10, "constellation".to_string())),
            (1002, (20, "postgres".to_string())),
        ]);
        let l = merge(s, &owners);
        let web = l.iter().find(|l| l.port == 8080).unwrap();
        assert_eq!(web.addrs, ["0.0.0.0", "::"]);
        assert_eq!(web.process.as_deref(), Some("constellation"));
        assert!(!web.local_only);
        let pg = l.iter().find(|l| l.port == 5432).unwrap();
        assert!(pg.local_only);
        let cups = l.iter().find(|l| l.port == 631).unwrap();
        assert_eq!(cups.process, None, "unknown owner");
        assert!(cups.local_only);
    }

    #[test]
    fn reads_this_machine() {
        // Smoke test: works wherever /proc exists, and returns well-formed entries.
        for l in collect() {
            assert!(l.port > 0 && !l.addrs.is_empty());
        }
    }
}
