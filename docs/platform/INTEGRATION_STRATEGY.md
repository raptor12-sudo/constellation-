# Integration Strategy

> Status: **draft for CTO approval**. Only the nmap and `ip` integrations exist today (✅).
> Docker is 🟡: ingest is ready, the client is a stub.

## 1. One adapter model for everything

Every external source or target is an **adapter** behind a small set of traits defined in the
`domain` crate. Services never know which protocol produced a fact.

```rust
// Sketch only: final signatures are decided in phase 1.
pub trait DiscoveryAdapter: Send + Sync {
    fn descriptor(&self) -> AdapterDescriptor;           // name, version, methods, privileges, IPv4/IPv6
    async fn run(&self, job: &JobContext, targets: &TargetSet)
        -> Result<ObservationBatch, AdapterError>;        // never touches the DB
}

pub trait MetricsAdapter: Send + Sync {
    async fn poll(&self, ctx: &PollContext, subjects: &[MetricSubject])
        -> Result<Vec<MetricSample>, AdapterError>;
}

pub trait ConfigAdapter: Send + Sync {                    // read capability
    async fn fetch_config(&self, dev: &DeviceAccess) -> Result<ConfigText, AdapterError>;
    async fn read_state(&self, dev: &DeviceAccess, q: &StateQuery) -> Result<StateSnapshot, AdapterError>;
}

pub trait DeviceWriter: Send + Sync {                     // write capability, held only by operations
    fn supported(&self) -> &[OperationKind];
    async fn dry_run(&self, dev: &DeviceAccess, op: &TypedOperation) -> Result<Plan, AdapterError>;
    async fn apply(&self, dev: &DeviceAccess, plan: &Plan) -> Result<ApplyReport, AdapterError>;
}
```

`AdapterDescriptor` carries what the specification requires for every discovery operation:

| Field | Example (nmap host discovery) |
|---|---|
| method | `icmp_arp_sweep` |
| required privileges | `raw_socket` (falls back to `tcp_connect` ping without it) |
| default timeout | 120 s per /24 |
| concurrency limit | 1 process per site, nmap `--min-parallelism` unchanged |
| retry policy | `--max-retries 1`; job-level retry 0 |
| schedule | from profile (default 300 s) |
| authorization | targets ⊆ approved scope (engine-enforced) |
| normalization | `nmap_xml` → `Observation::{HostAlive, ArpEntry, DnsName}` |
| error handling | timeout → partial results kept, run marked `partial` |
| provenance | adapter `nmap@7.95`, collector id, run id |
| confidence | ARP 80, ICMP-only 60, PTR 50 |

**Contract tests:** each adapter ships recorded fixtures (raw protocol output) and a golden
`ObservationBatch`. That is exactly how the nmap parser is tested today with
`tests/fixtures/*.xml`.

## 2. Integration catalogue and order

| Integration | Kind | Library / mechanism | Prio | Phase | Status | Notes |
|---|---|---|---|---|---|---|
| nmap (ping/ARP, TCP SYN/connect, UDP, -sV, -O) | discovery | subprocess, argv, XML | P0 | 2 | ✅ (no UDP, IPv4 only) | Reuse `scan/nmap.rs`, `nmap_xml.rs` |
| Local interfaces/routes | discovery | `ip -j` subprocess | P0 | 2 | ✅ | Add IPv6, neighbor table `ip -j neigh` (passive ARP/ND, no probe) |
| Native ICMP / TCP connect checks | monitoring | raw ICMP socket (CAP_NET_RAW) or unprivileged ICMP datagram sockets on Linux; tokio TCP | P0 | 5 | 🔜 | Avoid spawning nmap every 60 s for monitoring |
| Docker Engine API | discovery | bollard (already a dependency) via unix socket or TCP+TLS | P1 | 2 | 🟡 | Ingest done + tested; implement `scan/docker.rs`; add events stream |
| SNMP v2c/v3 | discovery, monitoring, topology | 💡 ADR-013: pure Rust crate vs net-snmp CLI | P1 | 2/4/5 | 🔜 | MIBs: SNMPv2-MIB, IF-MIB, IP-MIB, LLDP-MIB, CISCO-CDP-MIB, BRIDGE-MIB, Q-BRIDGE-MIB, ENTITY-MIB, HOST-RESOURCES-MIB, POWER-ETHERNET-MIB |
| LLDP / CDP | topology | via SNMP; later local `lldpd` socket on the collector host | P1 | 4 | 🔜 | Evidence source `lldp`/`cdp` |
| FDB / MAC tables | topology | SNMP BRIDGE/Q-BRIDGE | P1 | 4 | 🔜 | Single-MAC port heuristic |
| Routing tables | topology / IPAM | SNMP IP-FORWARD-MIB; SSH fallback | P2 | 4 | 🔜 | |
| DHCP / DNS sources | discovery | Read-only APIs: Kea (REST), dnsmasq lease file (local), Pi-hole API, Windows DHCP via import | P2 | 3 | 🔜 | Leases are strong IP↔MAC↔hostname evidence |
| SSH | config, operations | 💡 `russh`; per-vendor dialect modules (Cisco IOS/NX-OS, Juniper, Arista, MikroTik, OpenWrt, Linux) | P2 | 6 | 🔜 | Host-key pinning; typed operations only |
| Vendor APIs | discovery, config, operations | HTTPS (reqwest + rustls): UniFi, Omada (read-only import moved to phases 3–5, see §5.6), MikroTik REST, OPNsense/pfSense, Aruba Instant On | P2 | 6+ | 🔜 | One adapter per vendor; priority by user demand |
| Proxmox VE API | discovery (VMs, LXC, bridges, VLAN-aware bridges) | HTTPS API token | P2 | 3 | 🔜 | VM UUID = strong identifier |
| Kubernetes API | discovery | kube-rs (heavy: only behind a cargo feature, off on Edge) | P3 | later | 🔜 | |
| NetFlow v5/v9, IPFIX, sFlow | monitoring | UDP collector module | P3 | later | 🔜 | Separate module; can run on collectors only |
| Syslog | monitoring | UDP/TCP 514 listener | P3 | later | 🔜 | |
| Notifications | output | SMTP, generic webhook, ntfy, Gotify | P1 | 5 | 🔜 | Outbound only to configured hosts (SSRF rules) |
| Import/export | data | CSV, JSON; NetBox-compatible export (later) | P2 | 3/4 | 🟡 CSV/JSON export exists | |

**Order rationale:**
1. Finish what exists (Docker).
2. SNMP unlocks inventory quality, topology and monitoring at once, so it gets the most value per
   unit of work.
3. Write-capable integrations (SSH, vendor APIs) come last because they need the vault, RBAC,
   audit and the operations engine first.

## 3. Feature flags and footprint

Heavy integrations are **Cargo features** so that the Edge build stays small:

| Feature | Default Edge | Default Server |
|---|---|---|
| `docker` | on | on |
| `snmp` | on | on |
| `ssh` | off (download "full" build) | on |
| `vendor-apis` | off | on |
| `proxmox` | on (HTTP client shared with notifications) | on |
| `kubernetes` | off | off |
| `flows` | off | off |

Release CI publishes `constellation-pi-arm64` (Edge features) and `constellation-*-full` (all
features) and records binary sizes for each.

## 4. Unresolved integration questions

1. **SNMP library** (ADR-013): the pure-Rust crates are young and SNMPv3 (USM auth/priv) coverage
   varies. A spike must test v3 authPriv (SHA-256/AES-128) against `snmpsim` and one real switch
   before committing. The fallback is the net-snmp CLI (`snmpbulkwalk`) with argv. It is proven,
   but output parsing is fragile and it needs an extra package on the Pi.
2. **Vendor priority:** which switch/AP brands does the first customer base use? The answer
   decides the first SSH dialect and vendor API (see the final report's questions).
3. **NetBox interoperability:** should Constellation be able to *sync* with an existing NetBox
   as the IPAM source of truth, or only export? This affects whether IPAM records can be
   `imported` (assertion level) and read-only.


## 5. Approved hybrid plugin and integration model

The product direction is HYBRID + ALL + COMMUNITY. This extends the adapter model above; it does
not replace it.

### 5.1 Discovery and fingerprinting

- The planned DiscoveryAdapter (sketch in §1, not implemented yet) is the only protocol execution abstraction; integrations are connection-bound adapters run as discovery jobs.
- Built-in Nmap, local network information and future native protocol adapters are registered
  internally.
- Service fingerprinting consumes normalized observations and produces assessments with evidence,
  confidence, status and signature-set version.
- A fingerprint result can recommend an adapter/plugin, but cannot install or connect it.
- All adapter results flow to Observation and then inventory reconciliation.

### 5.2 Plugin delivery classes

| Class | Delivery/runtime | Trust |
|---|---|---|
| Built-in | Compiled into Constellation; internal Rust traits | Shipped and reviewed with Constellation release |
| External official/community | Separately versioned artifact, isolated process over typed RPC | Manifest validation, digest/signature verification, publisher provenance, review status and explicit admin enablement |

Do not load arbitrary community native libraries into the main process. WASM may be evaluated
later for suitable workloads; it is not a prerequisite for the first plugin release.

### 5.3 Manifest minimum

A versioned manifest declares stable ID, semantic version, publisher, license, repository,
plugin API compatibility, supported products/protocols, execution mode, platform/architecture,
dependencies, capabilities, requested permissions, configuration schema, artifact digest,
signature metadata, health check and maintenance status.

The host validates the manifest and enforces the granted capability subset. Manifest-declared
permissions are requests, not authority.

### 5.4 Integration connection lifecycle

Plugin installation and integration connection are two separate state machines: see the normative state-machine table in [DOMAIN_MODEL.md §10.1](DOMAIN_MODEL.md#101-normative-state-machines).

Catalogue publication/review state is separate from local installation state and integration
connection state. Connections reference vault credentials, declare org/site scope, and expose
health and sync state. Every sync emits observations; no plugin writes inventory projections.

### 5.5 Catalogue policy

Community contributions are allowed, but catalogue synchronization is optional and outbound-only.
The local registry and installed integrations work offline. Support pinned versions, signed
releases, revocation, advisories, reporting and takedown. Never silently update an enabled plugin.

### 5.6 Initial adapters

Preserve Nmap and local network adapters; complete Docker (bollard); implement generic TCP/HTTP/TLS
fingerprinting; continue the SNMP spike; then add read-only Proxmox and Omada integrations after
vault and endpoint-security foundations. Write-capable SSH/vendor adapters remain behind
Operations prerequisites.
