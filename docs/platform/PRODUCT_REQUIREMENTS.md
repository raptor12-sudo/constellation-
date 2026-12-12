# Product Requirements: Constellation Network Management Platform

> Status: **draft for CTO approval**. Baseline: v0.1.0 at commit `9b38ae5`. Legend: see
> [README](README.md#status-legend-used-everywhere).

## 1. Vision

Constellation evolves from a **home network discovery dashboard** (v0.1.0) into a **unified network
management platform**: discovery, inventory, topology, IPAM, monitoring, configuration management,
human-approved administration and multi-site collectors, all in one coherent interface. It must
still install in two minutes on a Raspberry Pi.

Guiding principles:

1. **Trustworthy data before more data.** Every fact carries its source, its time and a confidence
   level. A guess never overwrites a verified fact.
2. **Read first, write later, and write only with a human in the loop.** Administration comes after
   inventory and topology are reliable. Every change goes through an approval lifecycle.
3. **One product, three sizes.** The same architecture and API serve Edge (Pi), Server and
   Distributed deployments.
4. **Lightweight by default.** No component is added without a measured need. The Pi budget
   (image < 60 MB, idle RAM < 30 MB, startup < 1 s) stays a release criterion for the Edge profile.
5. **Safe by construction.** Scans stay inside authorized scopes, nothing runs through a shell,
   and secrets are never in plaintext or in logs.

## 2. Personas and use cases

| Persona | Context | Primary use cases |
|---|---|---|
| **Homelabber** | 1 site, 20–200 devices, Pi | "What is on my network?", new-device alerts, open ports, Docker map |
| **SMB IT admin** | 1–5 sites, 100–2 000 devices, managed switches | Inventory, IPAM, switch-port mapping, uptime and interface monitoring, config backups |
| **Enterprise / campus network engineer** | 10–500 sites, 10k+ devices, VLANs, VRFs | Physical/logical topology from LLDP/CDP/FDB, IPAM with VRFs, change control with approvals, RBAC, audit |
| **MSP / ISP operator** | Many organizations | Organization isolation, distributed collectors, per-tenant reporting |
| **Security reviewer** | Any size | Exposed services, unknown devices, change history, audit log |

Ten reference use cases are used throughout to validate the domain model
([DOMAIN_MODEL.md §9](DOMAIN_MODEL.md#9-validation-against-use-cases)):

- **UC1** Discover everything on authorized subnets and show it within one fast-scan interval.
- **UC2** Recognize the same device when its IP changes (DHCP) and keep its history.
- **UC3** Tell which switch port a device is plugged into, with evidence.
- **UC4** Show subnet utilization and detect IP conflicts and overlapping prefixes.
- **UC5** Alert when a monitored interface goes down or exceeds a threshold.
- **UC6** Back up a switch configuration nightly and show what changed.
- **UC7** Move an access port to another VLAN with approval, execution, verification and audit.
- **UC8** Run a remote site's discovery through a collector without opening inbound firewall ports.
- **UC9** Give a read-only auditor access to one site only.
- **UC10** Mark a device as manually verified and keep that validation when weaker scans disagree.

## 3. Functional requirements

Requirement IDs are stable and referenced by the roadmap. **P0** = needed for the next platform
release, **P1** = needed for SMB, **P2** = enterprise/scale, **P3** = later extension.

### 3.1 Discovery (DISC)

- **DISC-1** A pluggable discovery engine. Each method is an adapter declaring scope, privileges,
  timeout, concurrency, retries, schedule, authorization status, normalization, error handling,
  provenance and confidence.
- **DISC-2** Methods: ARP, ICMP, TCP connect, TCP SYN (with privileges), UDP, Nmap, SNMP v2c/v3,
  LLDP, CDP, FDB tables, routing tables, DHCP/DNS sources, SSH, vendor APIs, Docker, Proxmox, and
  later Kubernetes.
- **DISC-3** IPv4 and IPv6.
- **DISC-4** Discovery never targets addresses outside an **authorized scan scope** (see SEC-7).
- **DISC-5** Every result becomes an **observation** with source, timestamp and confidence. It is
  never written straight into current state.

### 3.2 Inventory (INV)

- **INV-1** Physical, virtual, network, server, workstation, AP, firewall, printer, IoT,
  container, VM and cloud asset types.
- **INV-2** Device → interfaces → addresses (1:N:N). An IP address is never a device identity.
- **INV-3** Multiple identifiers per device (MAC, serial, SNMP engine ID, chassis ID, container ID,
  VM UUID, hostname), each with a strength.
- **INV-4** Identity reconciliation (merge and split) that preserves history and can be undone.
- **INV-5** Manual fields and validations are never overwritten by weaker automated evidence.
- **INV-6** Tags, custom names, notes, ownership.

### 3.3 Topology (TOPO)

- **TOPO-1** Logical (L3: subnets, routes, gateways) and physical (L2: links, ports) views.
- **TOPO-2** LLDP/CDP neighbors, FDB/MAC tables, VLAN membership, device-to-switch-port mapping.
- **TOPO-3** Every link has evidence records and a confidence. **No physical link is inferred
  from IP proximity.**
- **TOPO-4** Topology snapshots and change history.

### 3.4 IPAM

- **IPAM-1** IPv4/IPv6 prefixes, hierarchical subnets, VRFs, VLANs, gateways.
- **IPAM-2** Address inventory (observed and declared), reservations, allocation history.
- **IPAM-3** Conflict detection (same IP, different MAC at the same time) and overlap detection
  (within a VRF).
- **IPAM-4** Utilization statistics per prefix.

### 3.5 Monitoring (MON)

- **MON-1** ICMP and TCP checks; SNMP polling of uptime, CPU, memory, temperature, interface
  status, bandwidth, errors and discards.
- **MON-2** Historical metrics with retention and roll-ups.
- **MON-3** Threshold rules, alerts with lifecycle (open → acknowledged → resolved), notifications.
- **MON-4** Reports.
- **MON-5** NetFlow/sFlow/IPFIX and syslog designed as future modules.

### 3.6 Configuration management (CFG)

- **CFG-1** Per-vendor adapters to fetch, back up and version configurations.
- **CFG-2** Diffs, change detection and history; restore where the adapter supports it.
- **CFG-3** Secrets in configurations are masked in UI, API and logs.

### 3.7 Administration and operations (OPS)

- **OPS-1** Supported operations: interface enable/disable, VLAN assignment, supported interface
  settings, PoE on/off, applying supported configuration templates, approved command templates,
  maintenance workflows.
- **OPS-2** Mandatory lifecycle: `PROPOSED → VALIDATED → AWAITING_APPROVAL → APPROVED → EXECUTING →
  SUCCEEDED | FAILED | CANCELLED`, plus `EXPIRED` and `ROLLBACK_REQUIRED`.
- **OPS-3** Each operation records requester, target, change, before state, expected after state,
  impact assessment, approval, execution result, audit and rollback plan.
- **OPS-4** No HTTP route executes a change directly. **No free-form shell.**

### 3.8 Security (SEC)

- **SEC-1** Authentication, sessions, API tokens. **SEC-2** RBAC with site/organization scope.
- **SEC-3** Organization and site isolation. **SEC-4** Encrypted credential storage.
- **SEC-5** TLS (built in or via a reverse proxy). **SEC-6** Immutable audit log.
- **SEC-7** Network scope authorization for every scan. **SEC-8** Rate limiting and input validation.
- **SEC-9** Protection against command injection and SSRF. **SEC-10** Secure collector channel.
- **SEC-11** Not publicly exposed by default.

### 3.9 Automation, multi-site, collectors (AUTO, SITE, COL)

- **AUTO-1** Workflows triggered by events or schedules that can only *propose* operations
  (approval still applies), and notifications.
- **SITE-1** Organizations → sites → networks; every object scoped.
- **COL-1** Remote collectors: registration, authentication, job assignment, result sync, health,
  site isolation.

## 4. Feature matrix

Priority: P0–P3 as above. Complexity: S (days), M (1–3 weeks), L (1–2 months), XL (> 2 months).

| Feature | Current status (verified) | Target behavior | Dependencies | Prio | Cx | Acceptance criteria |
|---|---|---|---|---|---|---|
| Host discovery (ICMP+ARP via nmap `-sn`) | ✅ IPv4 only, `scan/nmap.rs`, fixtures tested | Adapter in discovery engine, IPv4+IPv6, observation output | Observation model | P0 | M | Same results as v0.1.0 on fixtures; IPv6 ND hosts found on a dual-stack test LAN |
| Auto-detection of local subnets | ✅ `scan/netinfo.rs` (`ip -j`), prefix clamped to `/MIN_AUTO_PREFIX` | Becomes a **proposed scope** that an admin approves (auto-approved on Edge) | Scan scope | P0 | S | No scan outside an approved scope; test proves out-of-scope target rejected |
| Deep scan (ports, services, OS) | ✅ nmap `-sS/-sT -sV -O`, batches of 16, `DEEPSCAN_ARGS` allow-list | TCP connect/SYN/UDP adapters with per-scope policy | Scope, jobs | P0 | M | Existing fixture tests pass; UDP top-N optional; per-job timeout respected |
| Device classification | ✅ `classify.rs` (role → ports → vendor → OS), unit-tested | Rule-based classifier producing a *classification observation* with confidence; manual override wins | Observation model | P1 | S | Manual category never overwritten by a scan (test) |
| Device identity (MAC else IP) | ✅ `store/ingest.rs` rules, 13 ingest tests | `DeviceIdentifier` table with strength; reconciliation events; reversible merge | Domain model, DB v2 | P0 | L | UC2 and UC10 tests; merge produces a `ReconciliationEvent` and can be undone |
| Multiple interfaces per device | ✅ `interfaces` table, one row per (device, network, ip) | Interface ≠ address: `interface` + `interface_address` | DB v2 | P0 | M | Device with 2 NICs × 2 IPs shows 2 interfaces and 4 addresses |
| IPv6 | 🟡 `interfaces.ipv6` column exists; nothing fills it from nmap | First-class IPv6 discovery, addresses, prefixes | Discovery engine | P1 | M | Dual-stack fixture yields v6 addresses linked to the right interface |
| Historical observations | 🟡 Only `first_seen`/`last_seen`; scans and logs are ring buffers; current state is overwritten | Append-only observations with retention; change events | DB v2 | P0 | L | Change of IP/port/OS produces a `ChangeEvent`; history visible per device |
| Docker discovery | 🟡 **Ingest is implemented and tested** (`ingest_docker`, 5 tests) and demo mode simulates it, but the **bollard scanner is a stub** (`scan/docker.rs` returns `Unavailable`) | Docker Engine API adapter (socket or TCP+TLS), events stream | Integration framework | P1 | M | Real socket test in CI (dockerd service); containers, networks, IPs ingested |
| Docker image / compose | 📄 `Dockerfile` and `docker-compose.yml` are **placeholders** | Multi-arch image < 60 MB | — | P1 | S | `docker run` works on arm64/amd64; image size checked in CI |
| Network map (graph) | ✅ Cytoscape, subnets/docker hubs, filters, saved positions | Separate logical and physical views with evidence-coloured links; large-graph clustering | Topology | P1 | L | 2 000-node site renders < 2 s; links show evidence on hover |
| Inventory table, export | ✅ Sorting, filters, CSV/JSON export | Server-side pagination/filtering via `/api/v1` | API v1 | P1 | M | 10k devices paginate < 200 ms server time |
| Real-time updates (SSE) | ✅ `/api/events` (`state`, `log`, `scan`, `ping`) | Typed, scoped events per organization/site; resumable (`Last-Event-ID`) | RBAC | P1 | M | A user only receives events for sites they can read (test) |
| Scheduling | ✅ 3 timers (fast/deep/docker), editable at runtime | Discovery profiles with per-scope schedules and job queue | Jobs | P0 | M | Two profiles with different schedules run independently; restart-safe |
| Logs / journal | ✅ Ring buffer (`logs` table), level filter | Split **operational log** vs **audit log** (append-only) | Security | P0 | S | Audit entries cannot be deleted through the API |
| Authentication | ✅ Single user (env), argon2/plain, HMAC token, IP rate limit | Users, sessions, API tokens, password hashing in DB, optional OIDC later | DB v2 | P0 | M | Existing env login still works (migration); token revocation works |
| RBAC & org/site isolation | 🔜 None (single admin) | Roles × permissions × scope (org/site) | Users | P1 | L | UC9 test: auditor of site A gets 404 on site B objects |
| Credential vault | 🔜 None (no device credentials yet) | Envelope-encrypted secrets, references only in API | Security | P1 | M | No secret appears in API responses, logs or backups in plaintext (test) |
| TLS | 🔜 None (HTTP only; reverse proxy documented) | Optional built-in TLS (rustls) + reverse-proxy guide | — | P1 | S | HTTPS with provided cert; HSTS when TLS on |
| SNMP v2c/v3 discovery & polling | 🔜 | SNMP adapter (system, interfaces, LLDP/CDP MIBs, Q-BRIDGE, FDB) | Vault, scope | P1 | L | Against snmpsim fixtures: sysDescr, ifTable, LLDP neighbors parsed |
| LLDP/CDP/FDB topology | 🔜 | Evidence-based links and port mapping | SNMP | P1 | L | UC3 with snmpsim switch fixtures |
| IPAM (prefixes, VRF, VLAN, conflicts) | 🔜 (subnets exist only as scan targets) | Full IPAM module | DB v2 | P1 | L | UC4 tests: overlap detection within VRF, conflict detection |
| Monitoring & alerts | 🔜 (only online/offline status) | Checks, metrics with roll-ups, alert rules, notifications | Jobs, SNMP | P1 | L | UC5; 1 000 interfaces polled every 60 s on Server profile within budget |
| Configuration backup & diff | 🔜 | SSH/API adapters, versioned backups, diffs, secret masking | Vault | P2 | L | UC6 against a simulated SSH device |
| Controlled operations | 🔜 | Operation engine with lifecycle, approval, rollback | RBAC, vault, adapters | P2 | XL | UC7; no route bypasses the engine (architecture test) |
| Automation workflows | 🔜 | Event/schedule triggers that *propose* operations | Operations | P3 | L | Workflow cannot execute without approval (test) |
| Distributed collectors | 🔜 | Collector mode of the same binary; outbound mTLS; job pull | Jobs, sites | P2 | XL | UC8 end-to-end in CI with 2 processes |
| PostgreSQL | 🔜 | Server profile option | Persistence abstraction | P2 | L | Whole repository test suite green on SQLite **and** PostgreSQL |
| OpenAPI documentation | 🔜 | Generated spec for `/api/v1` | API v1 | P1 | S | Spec served and validated in CI |
| Frontend React + TanStack Query | 🔜 (current: vanilla TS, by explicit SPEC decision) | See ADR-004 (proposed, needs approval) | API v1 | P1 | L | Feature parity with v0.1.0 UI, bundle budget respected |
| Proxmox / Kubernetes / vendor APIs | 🔜 | Integration adapters | Integration framework | P2/P3 | M each | Adapter contract tests with recorded fixtures |
| NetFlow/sFlow/IPFIX, syslog | 🔜 | Future modules (designed, not built) | Monitoring | P3 | L | — |

## 5. Gap analysis: v0.1.0 → target platform

### 5.1 What v0.1.0 really is (verified)

A **single-site, single-user, IPv4, read-only discovery dashboard**: about 6 400 lines of Rust (inline unit
tests included) plus about 540 lines of integration tests, and about 3 000 lines of TypeScript.
Measured on x86_64 (release build, demo mode): 5.0 MB binary, ready in 36 ms, 6.5 MB resident
memory when idle. It
has a clean, tested core:

- scanners return normalized results and **only `store::ingest` writes**;
- nmap runs with an argument array and inputs are validated;
- versioned migrations;
- a disciplined error policy.

### 5.2 Gaps by area

| Area | v0.1.0 | Target | Gap size | Notes |
|---|---|---|---|---|
| Domain model | 6 tables; device id is a semantic string (`mac:…`, `ip:…`, `ctr:…`); ports stored as JSON in `devices` | ~40 normalized entities, surrogate keys, identifiers, observations | **Large** | The core of the work; drives everything else |
| History | last/first seen only | Observations, change events, snapshots | **Large** | Prerequisite for reconciliation and trust |
| Tenancy | none | Org → site scope on every object | **Large** | Must be in schema v2 from day one, even if the Edge profile has one org |
| Discovery | nmap only, IPv4, 3 fixed scan types | Adapter engine, many protocols, IPv6, profiles, jobs | **Large** | nmap code is reusable as the first adapter |
| Topology | Star graph (subnet hub → devices) | Evidence-based L2/L3 | **Large** | Needs SNMP first |
| IPAM | none | Full | **Large** | Independent once DB v2 exists |
| Monitoring | online/offline | Metrics, alerts | **Large** | Needs jobs + SNMP |
| Config / operations | none | Full with approvals | **Very large** | Highest risk; last in order |
| Security | Single user, HMAC tokens, rate limiting, no TLS | RBAC, vault, audit, TLS, scope authz | **Medium-large** | Good foundations (argon2, constant-time compare, no shell) |
| API | Unversioned `/api`, DTOs mostly separate from rows | `/api/v1`, pagination, OpenAPI, RFC 9457 errors | **Medium** | Old API kept during transition |
| Storage | rusqlite, one mutex-guarded connection | Repository layer, SQLite + PostgreSQL | **Medium** | See ADR-003 |
| Frontend | Vanilla TS, Cytoscape | React + TanStack Query requested | **Medium** | Conflicts with original SPEC; ADR-004 |
| Deployment | Pi tarball + systemd; release CI | Edge/Server/Distributed, Docker image | **Medium** | Docker image is still a placeholder |

### 5.3 Reuse / refactor / defer

| Decision | Items |
|---|---|
| **Reuse as is** | nmap runner and XML parser (+ fixtures); `netinfo`; argument allow-list; auth primitives (argon2, HMAC, rate limiter); event bus + SSE; migration runner pattern; demo mode concept; release workflows; Pi installer and updater; Cytoscape style/layout code |
| **Refactor** | `store/ingest.rs` (1 550 lines) → split into reconciliation service + repositories over the new model; `scan/runner.rs` → job scheduler + adapter registry; `api/*` handlers → thin layer over services; single-user `Auth` → user/session service; semantic string IDs → surrogate IDs + identifiers |
| **Replace (with approval)** | Frontend framework (ADR-004); possibly rusqlite → SQLx (ADR-003) |
| **Defer** | Kubernetes, NetFlow/sFlow/IPFIX, syslog, cloud resources, OIDC/SAML, HA central server, automation workflows |
| **Fix soon, independent of the platform** | Docker scanner stub (already planned phase 4 of SPEC v0); Docker image placeholders; missing `LICENSE` file although `Cargo.toml` declares `license = "MIT"` |

## 6. Out of scope (explicitly)

- Unrestricted shell or arbitrary command execution on devices.
- Autonomous changes without human approval.
- Internet-wide or third-party scanning.
- Replacing a SIEM, a full NMS like Zabbix at its scale, or a CMDB with financial asset tracking.
