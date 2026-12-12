# Domain Model

> Status: **draft for CTO approval**. This model is validated against the use cases UC1–UC10 in
> [PRODUCT_REQUIREMENTS.md](PRODUCT_REQUIREMENTS.md#2-personas-and-use-cases) and against the
> v0.1.0 code. Physical tables are in [DATABASE_DESIGN.md](DATABASE_DESIGN.md).

## 1. Current model (v0.1.0, verified)

```mermaid
erDiagram
  devices ||--o{ interfaces : has
  networks ||--o{ interfaces : contains
  devices {
    text id PK "self, mac:xx, ip:x.x.x.x, ctr:name"
    text kind "host or container"
    text role "self or gateway"
    text category
    text ports "JSON array"
    text meta "JSON object"
    int first_seen
    int last_seen
  }
  networks {
    text id PK "subnet:CIDR or docker:name"
    text kind
    text cidr
  }
  interfaces {
    int id PK
    text device_id FK
    text network_id FK
    text ip
    text ipv6 "never filled"
    text mac
    text status
  }
  scans { int id PK }
  logs { int id PK }
  settings { text key PK }
```

Identity rules implemented in `store/ingest.rs` (SPEC v0 §4), with tests:

- MAC when known, otherwise IP.
- A MAC sighting absorbs an IP-only device (`merge_into`, which **deletes** the absorbed row).
- A DHCP change replaces the interface.
- Container addresses are never hosts.
- The scanner itself is always `self`.
- Offline, then purged after `STALE_DAYS`.

**Limits against the target:** a device ID that encodes identity cannot evolve when better
evidence arrives (serial, chassis ID). Merges are irreversible. There is no history, no
provenance, no confidence, no tenancy. Interface and address are one row, and services are JSON.

## 2. Core concepts

| Concept | Definition |
|---|---|
| **Observation** | A fact reported by one source: "source S saw MAC m at IP i on subnet n, confidence c", valid from `first_observed` to `last_observed`. Its content is immutable; the only update allowed is extending `last_observed` when the same source reports the identical fact again (coalescing, see [DATABASE_DESIGN §6](DATABASE_DESIGN.md#6-edge-sizing-estimate-to-verify-in-phase-1-spike)). |
| **Projection** | The current reconciled state (Device, Interface, InterfaceAddress, Service, Link…) derived from observations plus manual input. |
| **Evidence** | Link between a projection and the observations that support it. |
| **Confidence** | `0–100`, computed from source strength, freshness and corroboration. Stored with each evidence and summarized on the projection. |
| **Provenance** | Which adapter, collector, discovery run and credential (by reference) produced an observation. |
| **Assertion level** | `observed < inferred < imported < manual_verified`. A projection field set at a higher level is **never overwritten** by a lower one (domain rule 8). |
| **Scope** | Every object belongs to exactly one `organization`. Most belong to a `site` too. |

## 3. Bounded contexts and entities

```mermaid
flowchart LR
  subgraph Tenancy
    Organization --> Site
    Site --> Network
  end
  subgraph IPAM
    VRF --> Prefix["Subnet / Prefix"]
    VLAN
    IPAddress
    Reservation
  end
  subgraph Inventory
    Device --> Interface --> InterfaceAddress
    Device --> DeviceIdentifier
    Interface --> MacAddress
    InterfaceAddress --> ServiceEndpoint --> Service
  end
  subgraph Topology
    Link --> TopologyEvidence
    Neighbor
    MacTableEntry
    Route
    TopologySnapshot
  end
  subgraph Discovery
    DiscoveryProfile --> DiscoveryJob --> DiscoveryRun --> Observation
    ScanScope
  end
  subgraph Monitoring
    MetricDefinition --> MetricSample
    AlertRule --> Alert --> AlertEvent
  end
  subgraph Operations
    Operation --> OperationApproval
    Operation --> OperationExecution
    ConfigurationBackup --> ConfigurationDiff
  end
  subgraph Security
    User --> UserRole --> Role --> Permission
    Session
    ApiToken
    CredentialReference
    AuditLog
  end
  subgraph Collectors
    Collector --> CollectorHeartbeat
    Collector --> CollectorJob
  end
  InterfaceAddress -.-> IPAddress
  IPAddress -.-> Prefix
  Interface -.-> VLAN
  Link -.-> Interface
  Observation -.-> Device
  Operation -.-> Device
```

### 3.1 Tenancy

| Entity | Purpose | Key invariants |
|---|---|---|
| Organization | Tenant boundary | Every scoped row carries `organization_id`; cross-org references are rejected by FK + check in repositories |
| Site | Physical/administrative location | Belongs to one org; collectors and scan scopes attach to a site |
| Network | Administrative grouping (e.g. "Corporate LAN") | Optional; groups prefixes/VLANs inside a site |
| Circuit | WAN/ISP link | Deferred (P3); modeled as a Link with `kind = circuit` + provider metadata |

### 3.2 Inventory

| Entity | Purpose | Invariants |
|---|---|---|
| **Device** | Something with an identity: physical box, VM, container, cloud resource | Opaque UUIDv7 id. **Not** keyed by MAC or IP. `kind`, `type_id`, `model_id`, optional `parent_device_id` (container → host, VM → hypervisor, module → chassis) |
| **DeviceIdentifier** | Evidence of identity | `(org, scheme, value)` unique **while active**. Schemes and strengths: `serial` (90), `snmp_engine_id` (90), `lldp_chassis_id` (85), `vm_uuid` (95), `container_id` (95), `mac_burned_in` (70), `mac` (50, lowered to 10 for locally-administered/random MACs), `hostname` (30), `ip` (10, only for IP-only devices) |
| DeviceType / Manufacturer / DeviceModel | Reference data | Manufacturer from OUI or SNMP `sysObjectID`; model from vendor adapters |
| OperatingSystem | Normalized OS (family, name, version) | Attached to device with assertion level + confidence |
| **Interface** | A network attachment point of a device (physical port, vNIC, bridge, VLAN sub-interface) | Belongs to one device; has optional `ifIndex`, name, MAC, speed, admin/oper status, `parent_interface_id` (sub-interfaces, LAGs) |
| **InterfaceAddress** | An IP address assigned to an interface during a period | `(interface, ip, valid_from)`; `valid_to` set when it disappears. **Rule 5:** an IP moving to another device closes the old row and opens a new one; the history stays |
| MacAddress | Normalized MAC (value object, stored inline) | Flags `locally_administered`, `multicast`; never a reliable identity when locally administered (rule 3) |
| **Service / ServiceEndpoint** | What listens where: endpoint = (address, proto, port); service = detected product/version | **Rule 4:** a service belongs to an endpoint, not to a device. Replaces `devices.ports` JSON |
| DeviceTag | Free labels | Org-scoped tag catalog |

### 3.3 Topology

| Entity | Purpose | Invariants |
|---|---|---|
| **Link** | Relationship between two interfaces (L2 physical, L2 logical, L3 adjacency, virtual) | `layer`, `kind`; ordered pair to avoid duplicates; **must have ≥ 1 TopologyEvidence** (rule 6); `confidence` derived |
| **TopologyEvidence** | Why we believe a link exists | Sources: `lldp`, `cdp`, `fdb_single_mac` (a port learning exactly one MAC), `fdb_inference`, `arp_l3`, `docker_api`, `manual`. **IP proximity is not an accepted source for physical links** |
| Neighbor | Raw LLDP/CDP neighbor entry (observation-derived) | Kept even if it cannot be matched to a known device |
| MacTableEntry | FDB row (switch, port, VLAN, MAC, t) | Time-series with retention; input for port mapping |
| Route | Routing table entry (device, VRF, prefix, next hop, protocol) | Used for L3 topology and gateway detection |
| TopologySnapshot | Frozen copy of links at time t, with diff from previous | Created per completed topology run or on demand |

### 3.4 IPAM

| Entity | Purpose | Invariants |
|---|---|---|
| VRF | Routing domain | Overlap checks are **per VRF**. A default global VRF exists per org |
| Subnet (Prefix) | IPv4/IPv6 prefix, hierarchical (`parent_id`) | Unique `(vrf, prefix)`; a child must be contained in its parent; status `active / reserved / deprecated` |
| VLAN | 802.1Q VLAN | Unique `(site or vlan_group, vid)`; optional link to subnet(s) |
| IPAddress | IPAM record of one address in a VRF | Unique `(vrf, address)`; status `observed / allocated / reserved / dhcp`; links to InterfaceAddress when observed |
| Reservation | Range or single address reserved for a purpose | Cannot overlap another reservation in the same VRF |
| AllocationHistory | Who/what held an address when | Derived from InterfaceAddress periods + manual allocations |

Conflict = the same `(vrf, address)` with **two different MACs observed in overlapping windows**.
It becomes a `SecurityFinding` of type `ip_conflict`.

### 3.5 Discovery

| Entity | Purpose |
|---|---|
| ScanScope | Authorized target set: prefixes plus exclusions, site, allowed methods, max rate, maintenance windows, **approved_by / approved_at** |
| DiscoveryProfile | What to run: methods + options + schedule + credentials refs, bound to one or more scopes |
| DiscoveryJob | One scheduled or manual execution request (queued → running → done/failed/cancelled), assigned to the local engine or to a collector |
| DiscoveryRun | Execution record of one adapter within a job (started, finished, counts, errors) |
| **Observation** | Immutable fact (see §2). `kind` ∈ {host_alive, arp_entry, port_state, service_banner, os_guess, snmp_system, interface, lldp_neighbor, fdb_entry, route, container, vm, dns_name, dhcp_lease…}, payload JSON validated against a typed Rust enum |
| ObservationSource | Adapter + version + collector + credential reference |
| ReconciliationEvent | Identity decision: `created`, `matched`, `merged(a→b)`, `split`, `identifier_moved`, with rationale and reversibility data |
| ChangeEvent | Field-level change on a projection: entity, field, old, new, cause (observation or user) |

### 3.6 Monitoring, configuration, operations, security, collectors

These follow the specification list. Their invariants are:

- **MetricSample** is append-only, keyed by `(metric_id, ts)`, with roll-ups (5 min, 1 h).
- **Alert**: at most one *open* alert per `(rule, subject)`, so flapping updates the same alert.
- **ConfigurationBackup**: content is stored encrypted when it contains secrets. Identical content
  produces no new version (hash dedup).
- **Operation**: a state machine (§6). The *after state* is verified by a read-back.
- **CredentialReference**: the API only ever sees `{id, name, kind, scope}`. The secret material
  lives in the vault table, encrypted.
- **AuditLog**: append-only. A hash chain (each row stores the hash of the previous row) makes
  tampering detectable.
- **Collector**: is bound to one site. It can only receive jobs for scopes of that site.

## 4. Domain rules (from the specification), how they are enforced

| # | Rule | Enforcement |
|---|---|---|
| 1 | A device is not an interface | Separate tables; device has 0..N interfaces |
| 2 | An interface is not an IP address | `interface_address` table with validity period |
| 3 | A MAC is not always a reliable identity | Identifier strength; locally-administered/random MACs get strength 10 and never cause merges alone |
| 4 | A service belongs to an endpoint | `service_endpoint(address_id, proto, port)` |
| 5 | An IP may change ownership | Address rows have `valid_from/valid_to`; moving closes and opens |
| 6 | Physical topology requires evidence | `link` insert requires evidence in the same transaction (repository API makes it impossible otherwise) |
| 7 | Observations are historical | `observation` content is never updated (only `last_observed` is extended on an identical repeat); retention prunes by age |
| 8 | Manual validation is not overwritten | `assertion_level` per field group; reconciliation compares levels before writing |
| 9 | Clear org/site scope | `organization_id NOT NULL` on every scoped table; repositories take a `Scope` argument |
| 10 | Reconciliation preserves history | Merges re-point foreign keys and **tombstone** the absorbed device (`merged_into_id`), never delete; reversible via `ReconciliationEvent` |

## 5. Identity reconciliation algorithm (target)

```mermaid
flowchart TD
  O[New observation batch for run R] --> X[Extract candidate identifiers<br/>serial, chassis, engineID, vm/container id, MAC, hostname, IP]
  X --> M{Match existing active identifiers}
  M -- none --> C[Create device<br/>ReconciliationEvent created]
  M -- exactly one device --> U[Update projection<br/>respect assertion levels]
  M -- several devices --> S{Strongest identifier<br/>score ≥ 80 and unique?}
  S -- yes --> MG[Merge weaker into stronger<br/>tombstone + re-point FKs<br/>ReconciliationEvent merged]
  S -- no --> AMB[Do not merge<br/>flag ambiguity for review]
  U --> CH[Emit ChangeEvents]
  MG --> CH
  C --> CH
```

Compatibility with v0.1.0: every current device becomes a Device with identifiers derived from its
old ID:
- `mac:xx` gives a MAC identifier, strength 50;
- `ip:x` gives an IP identifier, strength 10;
- `ctr:name` gives a container name identifier;
- `self` gives `role = collector_host`.

The current merge behaviour (MAC absorbs IP-only) is exactly the "strongest unique" branch. The
existing ingest tests become reconciliation tests and must still pass (with assertions adapted to
UUIDs).

## 6. Operation state machine

```mermaid
stateDiagram-v2
  [*] --> PROPOSED: user or workflow creates
  PROPOSED --> VALIDATED: adapter dry-run OK,<br/>before-state captured, impact computed
  PROPOSED --> FAILED: validation error
  VALIDATED --> AWAITING_APPROVAL: submitted
  AWAITING_APPROVAL --> APPROVED: approver ≠ requester<br/>(configurable for Edge)
  AWAITING_APPROVAL --> CANCELLED: rejected / withdrawn
  AWAITING_APPROVAL --> EXPIRED: approval TTL elapsed
  APPROVED --> EXPIRED: execution window elapsed
  APPROVED --> EXECUTING: executor picks up,<br/>re-checks before-state
  APPROVED --> CANCELLED
  EXECUTING --> SUCCEEDED: read-back matches expected after-state
  EXECUTING --> ROLLBACK_REQUIRED: read-back mismatch or partial failure
  EXECUTING --> FAILED: adapter error, nothing changed
  ROLLBACK_REQUIRED --> EXECUTING: rollback operation approved
  ROLLBACK_REQUIRED --> FAILED: manual resolution recorded
  SUCCEEDED --> [*]
  FAILED --> [*]
  CANCELLED --> [*]
  EXPIRED --> [*]
```

Invariants:

- Transitions happen only inside the Operations service, with a row-level version check
  (optimistic lock).
- Every transition writes an AuditLog entry.
- `EXECUTING` re-reads the before state. If it drifted since validation, the operation goes back to
  `VALIDATED` and needs a new approval.
- An approval binds to a **hash of the operation payload**. Editing the payload invalidates the
  approval.

## 7. Confidence model (initial, tunable)

`confidence = min(100, base(source) × freshness(age) + corroboration bonus)`:

- `base`: manual 100, vendor API 95, SNMP/LLDP 90, Docker/Proxmox API 95, ARP 80, nmap OS 0–100
  (nmap accuracy), FDB single-MAC port 75, FDB multi-MAC 30, reverse DNS 50;
- `freshness`: 1.0 under 1 interval, decaying linearly to 0.5 at `STALE_DAYS`;
- corroboration: +10 per independent source, capped.

Thresholds for display: ≥ 80 solid, 50–79 dashed, < 50 hidden by default (togglable).

## 8. Retention (domain view)

| Data | Default Edge | Default Server | Notes |
|---|---|---|---|
| Observations (raw) | 7 days | 30 days | Projections and evidence keep the last supporting observation id |
| Change events | 1 year | 2 years | Small rows |
| Reconciliation events | forever | forever | Needed for reversibility |
| MAC table entries | 7 days | 30 days | Aggregated into port-mapping evidence |
| Metric samples raw / 5 min / 1 h | 2 d / 30 d / 1 y | 7 d / 90 d / 2 y | Roll-up job |
| Config backups | last 30 versions | last 365 versions | Per device |
| Audit log | forever (export + archive) | forever | Hash-chained |
| Operational log (journal) | 5 000 lines (today) | 30 days | Unchanged concept |

## 9. Validation against use cases

| UC | Entities exercised | Covered by model? |
|---|---|---|
| UC1 discover | ScanScope, DiscoveryProfile/Job/Run, Observation, Device, Interface, InterfaceAddress | ✅ |
| UC2 IP change | DeviceIdentifier (MAC), InterfaceAddress validity, ChangeEvent | ✅ |
| UC3 switch port | MacTableEntry, Neighbor, Link + TopologyEvidence | ✅ needs SNMP |
| UC4 utilization / conflicts | Subnet, VRF, IPAddress, InterfaceAddress, SecurityFinding | ✅ |
| UC5 interface alert | MetricDefinition/Sample, AlertRule, Alert | ✅ |
| UC6 config diff | CredentialReference, ConfigurationBackup/Diff | ✅ |
| UC7 VLAN change | Operation + Approval + Execution, Interface, VLAN, AuditLog | ✅ |
| UC8 remote collector | Collector, CollectorJob, Site, ScanScope | ✅ |
| UC9 scoped auditor | User, Role, Permission, UserRole(scope) | ✅ |
| UC10 manual validation | assertion level, ChangeEvent cause = user | ✅ |

**Entities deliberately deferred:** Circuit (P3), FlowRecord (P3), SyslogEvent (P3),
AutomationWorkflow/Run (P3, phase 7), cloud resource subtypes (P3). They are documented here so
that IDs and scopes stay consistent when they are added.


## 10. Service identification and plugin domain extensions

This extends the existing Service, ServiceEndpoint and Observation concepts. It must not create a
parallel inventory identity model.

| Concept | Purpose | Invariants |
|---|---|---|
| ServiceEvidence | Typed evidence attached to an observation/endpoint (protocol marker, banner hash, HTTP/TLS metadata, SNMP identity fields) | Bounded, provenance-linked, redacted; raw payload retention is opt-in |
| FingerprintSignature | Versioned rule used to evaluate evidence | Declarative and testable; no executable code supplied by a catalogue |
| FingerprintAssessment | Candidate product/platform/version with confidence and status | References evidence and signature-set version; never replaces stronger/manual assertions |
| PluginDescriptor | Validated metadata for a built-in or external plugin | Stable ID + version; declared capabilities are not granted permissions |
| PluginInstallation | Local installed artifact and verification state | Digest/signature verified; version pinned; separate from enablement |
| PluginPermissionGrant | Host-approved subset of requested capabilities | Scoped to org/site and revocable; host enforces every call |
| IntegrationConnection | Configured connection to an external platform/service | References plugin version and vault credential; explicit scope and granted capabilities |

Domain rules:
1. A service endpoint is not a device identity and may be observed before a device is reconciled.
2. Fingerprint assessments are evidence-based conclusions, not authoritative device keys.
3. Port numbers alone cannot confirm a product or version.
4. Plugin publication, verification, installation, enablement and connection are separate facts.
5. A plugin manifest requests capabilities; only a human-approved host grant authorizes them.
6. Integration data enters through Observation and the existing reconciliation service.
7. An integration connection belongs to an organization and, where relevant, one site.
8. Plugin processes do not own credentials; they receive narrowly scoped access only when required.

9. Fingerprint status vs assertion level: an automatic assessment writes at `inferred` (max status
   `identified`); an integration import writes at `imported`; only a manual verification
   (`manual_verified`) or authenticated `imported` evidence reaches `confirmed`. A port alone never
   exceeds `candidate`. Manual rejections are stored as negative assertions (endpoint + candidate)
   and are not re-proposed.
10. Identifier strength is assigned by the host per (source class, scheme), never by a plugin.
    Identifiers coming only from community plugins are capped below the merge threshold (80);
    such merges go to the ambiguity queue. Revoking a plugin quarantines its observations
    (`source_plugin_id`).
11. Fingerprint evidence = observations of kinds `banner`, `http_meta`, `tls_cert`, `ssh_ident`,
    `snmp_system`, `api_meta`. There is no separate ServiceEvidence/ServiceObservation table.
12. The host sets `org_id`/`site_id` of imported observations from the connection and its site
    mapping, never from plugin payloads.

### 10.1 Normative state machines

| Machine | States | Who moves it |
|---|---|---|
| Catalogue release | submitted → under_review → verified \| rejected; `published` flag independent; any → revoked | catalogue maintainers |
| Plugin installation (instance) | available → downloaded → verified → installed → enabled ⇄ disabled → removed | `plugins.install` / `plugins.enable` |
| Integration connection (org/site) | draft → credentials_configured → connection_tested → awaiting_authorization → connected → degraded \| disconnected \| revoked | `integrations.manage`; `awaiting_authorization → connected` requires `integrations.authorize` by a different user |

Published ≠ verified ≠ installed ≠ enabled ≠ connected.
