# Network intelligence: migration and module plan

Status: ✅ **approved** (answers in `DECISIONS.md`). Step 1 is implemented in v0.4.0: schema v3,
`arp.rs`, observation engine, alert engine, map colours. Step 2 (TLS, HTTP title, favicon) in
v0.5.0. Step 3 (mDNS, SSDP) in v0.6.0. The other steps are 🔜 planned. It answers the request
"inspect the repository and propose the `schema.rs` migration plan and the first modules" for the
protocol mission covering ARP, p0f, DHCP, mDNS/SSDP, LLDP/CDP/SNMP, TLS/favicon and Blue Team checks.

## 1. What the repository already has (v0.3.0)

| Need in the mission | Already there | Gap |
|---|---|---|
| WAL | ✅ `PRAGMA journal_mode=WAL`, `foreign_keys=ON` (`store/schema.rs`) | none |
| MAC anchor | ✅ device id is `mac:<mac>`, with `ip:<ip>` only when no MAC is known (`store/ingest.rs`) | a random MAC creates a new device each time it rotates |
| Multiple IPs | 🟡 `interfaces` holds one IPv4 and one IPv6 per (device, network) | several IPv6 addresses (SLAAC, temporary, ULA) are lost |
| ARP sweep | 🟡 nmap `-sn` already does ARP on local subnets; the MAC and vendor are stored | no U/L-bit check, no Proxy-ARP check, no IP→MAC history |
| OS fingerprint | 🟡 nmap `-O` on the deep scan (`os`, `os_family`, `os_accuracy`) | no passive TTL, TCP or DHCP evidence |
| L2 topology | 🟡 Omada connector (`meta.l2`) | no LLDP/CDP/SNMP, links stored as JSON in `meta` |
| History / alerts | ✅ `device_events`, 🟡 `alerts` table (schema v2, engine in lot 2) | the Blue Team rules |
| TLS / web | 🔜 planned for lot 3 (nmap `ssl-cert`, `http-title`) | SAN, favicon hash |

The rule "scanners never touch the DB, only `store::ingest` persists" stays. Every new module
returns a result struct and `ingest` correlates it.

## 2. Schema v3 (append-only migration)

`devices` and `interfaces` stay unchanged so v0.x keeps reading them. New tables:

```sql
-- Every MAC ever seen, mapped to the device it belongs to (the anchor indirection).
CREATE TABLE mac_identities (
  mac           TEXT PRIMARY KEY,
  device_id     TEXT NOT NULL,          -- no FK: survives "Oublier", like annotations
  randomized    INTEGER NOT NULL,       -- U/L bit (0x02 of the first octet) set
  first_seen    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL
);
CREATE INDEX idx_mac_identities_device ON mac_identities(device_id);

-- Every address of a device, IPv4 and IPv6, with where we learnt it.
CREATE TABLE addresses (
  device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ip         TEXT NOT NULL,
  family     INTEGER NOT NULL,           -- 4 or 6
  mac        TEXT,
  source     TEXT NOT NULL,              -- nmap | arp | ndp | dhcp | mdns | omada
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  PRIMARY KEY (device_id, ip)
);
CREATE INDEX idx_addresses_ip ON addresses(ip);

-- Passive and active OS evidence; one row per (device, source).
CREATE TABLE fingerprints (
  device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  source       TEXT NOT NULL,            -- tcp_syn | dhcp | nmap
  ttl          INTEGER,                  -- initial TTL rounded up to 32/64/128/255
  tcp_window   INTEGER,
  tcp_mss      INTEGER,
  tcp_options  TEXT,                     -- p0f order, e.g. "M,S,T,N,W"
  dhcp_params  TEXT,                     -- option 55, e.g. "1,3,6,15,119,252"
  dhcp_vendor  TEXT,                     -- option 60
  dhcp_host    TEXT,                     -- option 12
  os_guess     TEXT,
  confidence   INTEGER,                  -- 0-100
  ts           INTEGER NOT NULL,
  PRIMARY KEY (device_id, source)
);

-- Services announced on the LAN (mDNS, SSDP) or probed (HTTP title).
CREATE TABLE announcements (
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  proto     TEXT NOT NULL,               -- mdns | ssdp
  name      TEXT NOT NULL,               -- _ipp._tcp / urn:schemas-upnp-org:device:MediaRenderer:1
  data      TEXT NOT NULL DEFAULT '{}',  -- TXT records, friendlyName, model, manufacturer
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (device_id, proto, name)
);

-- Certificates served by the device (never certificates of sites it visits).
CREATE TABLE tls_certs (
  device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  port        INTEGER NOT NULL,
  subject     TEXT, issuer TEXT,
  san         TEXT NOT NULL DEFAULT '[]',
  not_before  INTEGER, not_after INTEGER,
  sha256      TEXT,
  self_signed INTEGER,
  http_title  TEXT,
  favicon_mmh3 INTEGER,                  -- Shodan-compatible MurmurHash3 of the base64 favicon
  last_seen   INTEGER NOT NULL,
  PRIMARY KEY (device_id, port)
);
CREATE INDEX idx_tls_expiry ON tls_certs(not_after);

-- Physical / logical links, whatever the source.
CREATE TABLE topology_links (
  a_device  TEXT NOT NULL, a_port TEXT NOT NULL DEFAULT '',
  b_device  TEXT NOT NULL, b_port TEXT NOT NULL DEFAULT '',
  source    TEXT NOT NULL,               -- lldp | cdp | snmp_fdb | omada
  vlan      INTEGER,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (a_device, a_port, b_device, b_port, source)
);

-- Raw IP↔MAC observations, kept 7 days: input of the ARP-spoofing and IP-conflict rules.
CREATE TABLE arp_observations (
  ip     TEXT NOT NULL,
  mac    TEXT NOT NULL,
  source TEXT NOT NULL,                  -- sweep | passive | dhcp_ack
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  PRIMARY KEY (ip, mac)
);

-- Backfill: every MAC already known becomes an identity of its device.
INSERT OR IGNORE INTO mac_identities(mac, device_id, randomized, first_seen, last_seen)
  SELECT mac, device_id, 0, MIN(last_seen), MAX(last_seen)   -- randomized: set in Rust, see note
  FROM interfaces WHERE mac IS NOT NULL GROUP BY mac;
INSERT OR IGNORE INTO addresses(device_id, ip, family, mac, source, first_seen, last_seen)
  SELECT device_id, ip, 4, mac, 'nmap', last_seen, last_seen FROM interfaces WHERE ip IS NOT NULL;
```

Note: SQLite cannot parse hex cleanly, so `randomized` is filled by a small Rust step that runs right
after the v3 migration, in the same transaction.

`device_events` and `alerts` (v2) are reused as they are: new event kinds (`mac_rotated`,
`os_changed`, `cert_renewed`, `link_moved`) and new alert kinds (§4).

**Retention**: `arp_observations` for 7 days, `announcements` and `fingerprints` refreshed on each
sighting and dropped with the device, `topology_links` not seen for 24 h are removed.

## 3. Randomized MACs and Proxy-ARP (identity rules in `ingest.rs`)

- **U/L bit**: `first_octet & 0x02 != 0` means a locally administered MAC (iOS, Android, Windows
  "random hardware addresses"). These devices are flagged and get the « MAC privée » badge.
- **Merge**: a new random MAC is attached to an existing device (through `mac_identities`, so the
  device id stays `mac:<first mac>`) only when **all** of these match, on the same network:
  - DHCP option 55 + option 60;
  - DHCP option 12 hostname (or mDNS name);
  - the previous MAC has gone quiet.
  Otherwise it is a new device. A wrong merge is worse than a duplicate, so the rule stays strict
  and every merge writes a `mac_rotated` event the user can see.
- **Proxy-ARP**: a MAC that answers for more than 10 IPs is a router, firewall or Wi-Fi extender.
  Its MAC is then **not** used as an identity for those IPs: they keep `ip:` ids. The MAC device is
  classified router. This fixes the current case where everything behind an extender collapses into
  one device.

## 4. Blue Team rules (feed the lot 2 alert engine)

| Rule | Input | Alert |
|---|---|---|
| Gateway ARP spoofing | `arp_observations` for the gateway IP: a second MAC, or the MAC changes outside a known replacement | critical, immediate |
| IP conflict | two MACs for one IP within 60 s, neither Proxy-ARP | warning |
| Rogue DHCP | a DHCP OFFER/ACK whose server id (option 54) is not in the allowed list (default: the gateway) | critical |
| New device on a critical subnet | `approved = 0` on a subnet marked critical | warning |
| Configuration drift | `port_opened` for 3389, 23, 445, 3306, 5432, 6379, 27017, 9200 or a new admin UI | warning |
| Critical machine down | `critical = 1` and offline for more than 2 min | critical |
| Certificate | `not_after` at D-30 / D-7 / D-1, or expired | info / warning / critical |

Alerts stay inside Constellation (no external channel, per your answer). They are deduplicated by
key and resolved automatically.

## 5. Modules

### 5.1 `scan/arp.rs`: first, no new dependency
It starts from what nmap `-sn` already returns on local subnets (IP + MAC):
- U/L bit, Proxy-ARP count, `arp_observations` writes (through `ingest`);
- gateway MAC check on each fast scan.
An own ARP sweep (raw socket, 5 ms between requests) only comes in phase 2, if nmap proves too slow
or too coarse. It needs a raw socket anyway (see §6).

### 5.2 `scan/probes.rs`: active, no root
- **TLS**: connect with rustls (already a dependency) and a verifier that accepts any certificate,
  to read the chain. Parse with `x509-parser` (new crate, about 300 KB). Collect SAN, `not_after`,
  issuer, self-signed.
- **HTTP**: `<title>` and `/favicon.ico`, hashed with MurmurHash3 x86_32 on the base64 text (the
  Shodan convention). That is about 30 lines written by us, no crate.
- **SSDP**: `M-SEARCH` on 239.255.255.250:1900, then a GET of the `LOCATION` XML only if its IP is
  the responder's and lies inside a scanned subnet (no SSRF towards the internet). Parsed with
  quick-xml (already a dependency).
- **mDNS**: a single `_services._dns-sd._udp.local` query and its answers, written by us over a UDP
  socket (about 200 lines). `mdns-sd` starts its own daemon thread and keeps it running, which
  does not fit the idle RAM budget.
- **SNMP** (opt-in, v2c read-only community): walk of `1.3.6.1.2.1.17.4.3.1.2` (BRIDGE-MIB FDB:
  MAC → bridge port) and LLDP-MIB on switches only. It goes into `topology_links`. Library choice
  to decide: `snmp2` (small, v1/v2c) or our own BER encoder.

### 5.3 `scan/sniffer.rs` + `scan/passive.rs`: passive, root
- `sniffer.rs` reads frames from an `AF_PACKET` socket with a kernel BPF filter (ARP, DHCP
  67/68, LLDP 0x88cc, CDP, mDNS 5353, SSDP 1900, TCP SYN to the host). **No libpcap**: its static
  musl cross-compilation for arm64 is fragile. Raw Linux socket via `libc` plus `etherparse` for
  parsing (pure Rust, no allocation per packet).
- `passive.rs` turns frames into observations:
  - DHCP options 12/55/60/54 (+ rogue DHCP);
  - ARP replies (+ spoofing);
  - LLDP/CDP neighbour;
  - p0f-style TCP SYN signature (TTL, window, MSS, option order) matched against a small embedded
    table, not the full p0f database.
  Observations are batched every 10 s into a `PassiveResult` for `ingest`.

**What a passive sensor really sees on a switched LAN** (to set expectations):
- broadcasts and multicast: ARP, DHCP DISCOVER/REQUEST, mDNS, SSDP;
- traffic to or from the Constellation host itself;
- LLDP from **its own** switch port only (bridges do not forward 01:80:c2:00:00:0e);
- other machines' TCP SYNs and TLS SNI only with a mirror/SPAN port.
p0f therefore mostly applies to clients that talk to Constellation, and SNI is out of reach without
a mirror port.

## 6. Risks and constraints

| Topic | Risk | Proposal |
|---|---|---|
| Privileges | raw sockets need root or `CAP_NET_RAW`. The Pi service already runs as root; the future Docker image needs `network_mode: host` + `cap_add: NET_RAW` | passive capture opt-in (`PASSIVE=true`), off by default |
| Cross-build | libpcap + static musl is brittle | AF_PACKET + `etherparse`, no C library |
| Footprint (< 30 MB idle RAM) | a capture thread and buffers | one thread, 2 MB ring, kernel filter; RAM measured before release |
| New crates | `etherparse`, `x509-parser`, maybe `snmp2`, `libc` | all pure Rust or already transitive; `mdns-sd` and `pnet` avoided |
| Privacy | SNI and DNS sniffing record browsing habits | **not stored**. Only certificates *served* by devices are kept |
| Outbound calls | SSDP `LOCATION` fetch | LAN only, IP checked against scanned subnets, 2 s timeout, 64 KB limit |
| Wrong merges | random-MAC merge can join two phones | strict all-match rule, visible event, "split" action in the card later |
| Wi-Fi | AF_PACKET on wlan0 does not see other clients' unicast | documented; wired port recommended |

## 7. Proposed order (merged with the remaining lots 2–5)

1. **v3 migration + `arp.rs`** (U/L bit, Proxy-ARP, gateway MAC check) and the **alert engine**
   (lot 2), using the existing data. No new privilege, no new crate.
2. **`probes.rs` TLS/HTTP/favicon** (lot 3) with certificate expiry alerts.
3. **Map status colours, latency, folding** (lot 4).
4. **`probes.rs` mDNS + SSDP** → better names and categories (printers, TVs, Chromecast).
5. **`sniffer.rs` + `passive.rs`** (opt-in): DHCP fingerprint, rogue DHCP, ARP spoofing in real
   time, p0f, LLDP/CDP, random-MAC merge.
6. **SNMP** (opt-in) → `topology_links` for non-Omada switches.
7. **Docker image + compose, 60 s ping, nightly deep scan** (lot 5). It could come earlier if you
   want it sooner.

Each step: tests, `DECISIONS.md` entry, version bump, push and release, as for lot 1.

## 8. Questions before implementation

1. **Passive capture**: is it OK for it to be opt-in (`PASSIVE=true`, root / `CAP_NET_RAW`)? Or
   should it be on by default on the Pi, which already runs as root?
2. **libpcap**: is it OK to avoid it (AF_PACKET + etherparse, Linux only)? The mission names
   pcap, but it complicates the arm64 build.
3. **SNI / DNS**: is it OK to leave them out on privacy grounds? Or should they be an opt-in,
   aggregated mode that keeps domains only, with no per-device history?
4. **SNMP**: v2c read-only community only to start, v3 later?
5. **Order**: does the order in §7 suit you, with the alert engine first?
