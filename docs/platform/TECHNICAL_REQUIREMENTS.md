# Technical Requirements

> Status: **draft for CTO approval**. Legend: see [README](README.md#status-legend-used-everywhere).

## 1. Current architecture (verified at `9b38ae5`)

### 1.1 Component view

```mermaid
flowchart LR
  subgraph Browser
    UI["Vanilla TS SPA<br/>Cytoscape graph<br/>(embedded in binary)"]
  end
  subgraph Binary["constellation (single Rust binary)"]
    API["api/*<br/>axum handlers"]
    AUTH["auth.rs<br/>HMAC tokens, argon2, rate limit"]
    BUS["events.rs<br/>broadcast bus"]
    RUN["scan/runner.rs<br/>one scan per type, 409 if busy"]
    SCHED["scan/scheduler.rs<br/>3 timers"]
    NMAP["scan/nmap.rs + nmap_xml.rs"]
    NET["scan/netinfo.rs<br/>ip -j addr/route"]
    DEMO["scan/demo.rs"]
    DOCK["scan/docker.rs<br/>(stub)"]
    ING["store/ingest.rs<br/>identity & merge rules"]
    Q["store/query.rs<br/>DTO reads"]
    DB[("SQLite WAL<br/>1 connection + mutex")]
  end
  UI -- REST /api --> API
  UI -- SSE /api/events --> API
  API --> AUTH
  API --> RUN
  API --> Q
  SCHED --> RUN
  RUN --> NMAP & NET & DEMO & DOCK
  RUN -- FastResult/DeepResult/DockerResult --> ING
  ING --> DB
  Q --> DB
  ING -. publish .-> BUS
  BUS --> API
  NMAP -- argv array --> nmapbin["nmap process"]
```

### 1.2 Assessment

| Aspect | Finding | Verdict |
|---|---|---|
| Layering | Scanners return pure results; **only `ingest` writes**. Handlers call `runner`/`query`. | ✅ Strong base: keep the principle |
| Module size | `store/ingest.rs` is 1 552 lines and mixes reconciliation, classification calls and SQL | 🟡 Refactor into domain service + repositories |
| Identity | String IDs encode the identity rule (`mac:…`, `ip:…`, `ctr:…`, `self`). Merging deletes the weaker row | 🟡 Works for homelab; loses history and cannot be undone |
| Data model | `devices.ports` and `devices.meta` are JSON columns; `interfaces` mixes interface and address | 🟡 Must normalize for services, IPAM and history |
| Concurrency | One SQLite connection behind `std::sync::Mutex`, used via `spawn_blocking` | ✅ Right for Edge; ⚠️ readers block on writers at Server scale |
| Jobs | One process per scan type; no persistent queue; scheduler state in memory | 🟡 Acceptable now; needs a job model for profiles and collectors |
| Errors | `thiserror` `AppError` → HTTP; `anyhow` internally; no `unwrap` in app code | ✅ |
| Security | Argon2, constant-time compare (`subtle`), HMAC tokens, per-IP rate limit, nmap argv + allow-list, CIDR validation | ✅ Good; single user, no TLS, no RBAC |
| Observability | `tracing` with `LOG_LEVEL`; journal table mirrors it | 🟡 No metrics endpoint, no request IDs |
| Tests | 48 unit + 9 integration, real nmap XML fixtures; clippy/fmt clean in CI | ✅ |
| Footprint | 5.0 MB binary, 36 ms to ready, 6.5 MB RSS idle (x86_64, demo mode, measured) | ✅ Far below budget |
| Frontend | Vanilla TS (≈ 3 000 lines), store + subscribe, hash router, Cytoscape lazy-loaded | ✅ Fits the v0 scope; ⚠️ will strain with dense CRUD screens |

## 2. Target architecture

### 2.1 Principles

1. **Modular monolith first.** A single process (plus optional collectors) with modules that have
   explicit interfaces and no cycles. Split into separate services only on measured evidence
   (CPU isolation, independent scaling, fault isolation).
2. **Hexagonal boundaries.** Domain logic is independent of axum, SQL and protocols. Adapters
   (HTTP, DB, nmap, SNMP, SSH, Docker…) plug in through traits.
3. **Observations in, projections out.** Collectors produce observations. A reconciliation service
   turns them into current state plus change events.
4. **Every write to infrastructure goes through the Operations engine.**
5. **The compiler enforces boundaries.** Move to a **Cargo workspace** so that a dependency
   cycle cannot compile (ADR-002).

### 2.2 Module (crate) map

```mermaid
flowchart TB
  app["constellation (bin)<br/>wiring, config, profiles"]
  api["api<br/>axum, /api/v1, SSE, OpenAPI"]
  subgraph services
    disc["discovery<br/>engine, scheduler, scopes"]
    inv["inventory<br/>reconciliation, identity"]
    topo["topology"]
    ipam["ipam"]
    mon["monitoring<br/>checks, metrics, alerts"]
    cfg["configuration<br/>backups, diffs"]
    ops["operations<br/>lifecycle, approvals"]
    sec["security<br/>users, RBAC, vault, audit"]
    col["collectors<br/>registry, job dispatch"]
  end
  adapters["adapters<br/>nmap, arp, icmp, snmp, ssh,<br/>docker, proxmox, vendor APIs"]
  store["store<br/>repositories, migrations<br/>SQLite | PostgreSQL"]
  domain["domain<br/>entities, value objects,<br/>IDs, errors, traits"]

  app --> api & services & adapters & store
  api --> services
  services --> domain
  adapters --> domain
  store --> domain
  disc --> inv
  topo --> inv
  ipam --> inv
  mon --> inv
  cfg --> inv
  ops --> inv & sec & cfg
  col --> disc
  services -. "traits (ports)" .-> store
  services -. "traits (ports)" .-> adapters
```

Rules:

- `domain` depends on nothing internal: no axum, no rusqlite, no tokio runtime types in its
  signatures except `async fn` in traits.
- Services depend on `domain` and on **traits** (`DeviceRepository`, `DiscoveryAdapter`,
  `SecretStore`…). The binary injects implementations.
- `api` contains **no business logic**: parse → authorize → call service → map to DTO.
- Only `inventory` (reconciliation) writes inventory state, which keeps today's "only ingest
  writes" rule.
- Only `operations` calls adapter **write** methods. Adapter traits split read and write
  capabilities so that this is checkable (an architecture test greps for `WriteCapability` usage
  outside `operations`).

### 2.3 Runtime flows

```mermaid
sequenceDiagram
  participant S as Scheduler
  participant D as Discovery engine
  participant A as Adapter (e.g. nmap)
  participant R as Reconciliation (inventory)
  participant DB as Store
  participant B as Event bus
  S->>D: job due (profile P, scope X)
  D->>D: check scope authorization & limits
  D->>A: run(target set, policy)
  A-->>D: Vec<Observation> (+ provenance, confidence)
  D->>DB: append observations (discovery_run)
  D->>R: reconcile(run_id)
  R->>DB: load current state + identifiers
  R->>DB: upsert projections, write change_events, reconciliation_events
  R->>B: publish DeviceChanged / NewDevice
  B-->>API: SSE to authorized clients
```

## 3. Non-functional requirements

| ID | Requirement | Edge (Pi 4/5) | Server | How verified |
|---|---|---|---|---|
| NFR-1 | Idle RAM | < 30 MB (today 6.5 MB) | < 300 MB at 10k devices | CI benchmark + Pi soak test |
| NFR-2 | Startup to ready | < 1 s | < 5 s (incl. migrations check) | CI timing |
| NFR-3 | Image / binary | image < 60 MB, binary < 15 MB | — | CI size gate |
| NFR-4 | Inventory scale | 2 000 devices | 100 000 devices, 500 sites | Synthetic load generator |
| NFR-5 | API latency (p95, list endpoints, paginated) | < 150 ms | < 300 ms | Load test |
| NFR-6 | Monitoring throughput | 200 metrics/s sustained | 20 000 metrics/s | Bench with synthetic samples |
| NFR-7 | Discovery concurrency | bounded (default 64 probes) | configurable per collector | Adapter tests |
| NFR-8 | Availability | single node; survives restart without losing jobs | optional HA central later (deferred) | Restart test |
| NFR-9 | Data durability | WAL + `synchronous=NORMAL`; nightly backup command | PostgreSQL backups | Restore drill |
| NFR-10 | Architectures | arm64, x86_64 (musl static) | same | Release CI |
| NFR-11 | Offline | no outbound calls except configured integrations | same | Network-deny test |
| NFR-12 | Accessibility | WCAG 2.1 AA for core screens | same | axe in CI |

**Measurement rule:** each phase reports binary size, idle RSS, RSS under a 500-device simulated
scan, and CPU usage on a Pi 5. A regression of more than 20% blocks the release unless it is
justified in an ADR.

## 4. Technology choices (evaluated against existing dependencies)

| Concern | Today | Target | Decision status |
|---|---|---|---|
| Runtime / HTTP | tokio 1.54, axum 0.8, tower-http 0.7 | same | ✅ keep |
| Serialization | serde, serde_json | same | ✅ keep |
| Logging | tracing + env-filter | + JSON formatter option, request IDs | ✅ extend (no new crate needed for request IDs: tower-http `request-id` feature) |
| DB access | rusqlite 0.44 (bundled) | Repository traits; SQLx for SQLite + PostgreSQL **or** rusqlite + tokio-postgres | 💡 ADR-003, needs a measured spike |
| Migrations | Custom runner on `user_version` | Per-dialect SQL migration files, same runner semantics | 💡 ADR-003 |
| OpenAPI | none | `utoipa` (derive-based, no runtime cost) | 💡 ADR-009 |
| IDs | semantic strings | UUIDv7 (`uuid` crate, `v7` feature) | 💡 ADR-005 |
| Secrets | none | XChaCha20-Poly1305 (`chacha20poly1305`, RustCrypto, same family as `hmac`/`sha2` already used) | 💡 ADR-011 |
| SNMP | none | Evaluate pure-Rust crates (`snmp2`, `csnmp`, `rasn-snmp`) vs net-snmp CLI subprocess | 💡 ADR-013, **unresolved** |
| SSH | none | `russh` (pure Rust, async) | 💡 ADR-013 |
| Docker | bollard 0.22 (declared, unused) | bollard | ✅ keep |
| TLS | none | `rustls` via `axum-server` or `tokio-rustls`, optional feature | 💡 ADR-012 |
| Frontend | Vanilla TS, Vite 8, Cytoscape 3.35, Lucide | React + TanStack Query + Cytoscape (requested) | 💡 ADR-004, conflicts with original SPEC |

**Dependency rule:** a new crate is accepted only with (a) a maintained release in the last 12
months, (b) a license compatible with the project license, (c) a binary-size delta measured on
the Edge build, and (d) a note in `ARCHITECTURE_DECISIONS.md`.

## 5. Testing strategy

| Level | Scope | Tooling | Present today |
|---|---|---|---|
| Unit | Domain rules (identity, reconciliation, IPAM math, state machine) | `cargo test` | ✅ (classify, ingest, auth, config, nmap_xml) |
| Fixture / golden | Protocol parsers (nmap XML, SNMP walks, LLDP, CLI outputs) | recorded fixtures in `tests/fixtures` | ✅ nmap only |
| Repository | Same suite against SQLite and PostgreSQL | `cargo test --features pg` + CI service container | 🔜 |
| Integration (API) | HTTP → service → DB | `tower::ServiceExt::oneshot` (already used) | ✅ 9 tests |
| Protocol simulation | SNMP (snmpsim), SSH (test server), Docker (dockerd in CI) | CI services | 🔜 |
| Security | AuthZ matrix tests (role × endpoint × scope), injection fuzzing on scope/target parsers, secret-leak tests | `cargo test`, `cargo fuzz` (optional) | 🟡 login rate-limit tested |
| Architecture | No API module imports `store`; no adapter write call outside `operations` | custom test or `cargo-deny`/`cargo-modules` check | 🔜 |
| E2E UI | Core flows | Playwright (already used for screenshots) | 🟡 manual scripts only |
| Performance | Footprint and scale budgets (§3) | bench binaries + Pi runner | 🟡 measured manually |


## 6. Service discovery, fingerprinting and plugin architecture

This is an additive target design for HYBRID + ALL + COMMUNITY. It extends §2 and
INTEGRATION_STRATEGY.md; it does not replace the discovery engine, job scheduler, scan scopes,
observation pipeline or reconciliation service.

### 6.1 Architecture decision

Use one modular-monolith architecture with four distinct responsibilities:

1. Service Discovery executes authorized methods through the planned DiscoveryAdapter contract (a sketch today, see INTEGRATION_STRATEGY §1; no trait exists in the code yet)
   and produces normalized observations.
2. Fingerprinting interprets observations and produces versioned identification assessments.
   It consumes evidence; it is not an independent scanner.
3. Plugin Registry indexes built-in and external plugin descriptors, catalogue metadata,
   compatibility, provenance, integrity and lifecycle state.
4. Integration Manager manages configured connections, credential references, capability grants,
   health and synchronization.

The planned DiscoveryAdapter remains the only protocol execution boundary; it must be proven on at least three built-in adapters (nmap, Docker, an HTTP/TLS probe) before any external contract is frozen. The plugin system must not become a
second adapter framework. External plugins may implement adapter capabilities through a stable
host contract; built-in adapters continue to use in-process Rust traits.

### 6.2 Component flow

~~~mermaid
flowchart LR
  Scope["Approved scope / source authorization"] --> Discovery["Discovery Engine"]
  Discovery --> Adapters["Built-in + approved external adapters"]
  Adapters --> Obs["Observation store"]
  Obs --> FP["Fingerprinting Engine"]
  FP --> Assessment["Assessments + evidence"]
  Assessment --> Registry["Plugin Registry"]
  Registry --> Suggest["Compatible plugin suggestions"]
  Admin["Administrator"] --> Review["Review / install / permission grant"]
  Review --> Manager["Integration Manager"]
  Vault["Credential Vault"] --> Manager
  Manager --> Conn["Scoped integration connection"]
  Conn --> Sync["Read-only sync / health"]
  Sync --> Obs
  Obs --> Reconcile["Inventory reconciliation"]
  Reconcile --> Inventory["Inventory / topology / monitoring"]
  Manager --> Ops["Operations engine for typed writes"]
~~~

The catalogue is not in the critical runtime path. The local registry resolves installed plugin
metadata without contacting the community service.

### 6.3 Module boundaries and contracts

Recommended logical modules, not a mandate to create four Cargo crates immediately:

- discovery: existing engine, scopes, profiles, jobs and adapter registry.
- fingerprinting: signature evaluation, evidence aggregation, confidence and assessment lifecycle.
- plugin_registry: manifest parsing/validation, local registry, catalogue client, version and trust.
- plugin_runtime: host lifecycle and execution boundary for external plugins.
- integration_manager: connection configuration, credential references, capability grants,
  health and synchronization.
- built-in and external adapter hosts: implementations of the planned adapter port.
- inventory: remains the sole owner of inventory projection/reconciliation writes.
- operations: remains the sole owner of infrastructure write capability.

Keep service endpoint and evidence types in domain unless a separate module provides a real
dependency boundary. Do not split each logical module into a crate until workspace migration and
dependency boundaries justify it. No cyclic dependencies. Domain must not depend on Axum, SQL
drivers or a concrete plugin runtime.

Illustrative contracts; final signatures must follow existing Rust conventions:

~~~rust
// Pure and synchronous: no network, no database, no async I/O.
trait FingerprintEngine {
    fn evaluate(
        &self,
        evidence: &[Observation],
        rules: &RuleSet,
    ) -> Vec<FingerprintAssessment>;
}

trait PluginProvider {
    fn descriptor(&self) -> PluginDescriptor;
    async fn health(&self, context: &PluginContext) -> Result<PluginHealth, PluginError>;
}

trait IntegrationConnector {
    async fn test_connection(
        &self,
        context: &IntegrationContext,
    ) -> Result<ConnectionTest, IntegrationError>;
}
// Synchronization is NOT a separate trait: a connection-bound DiscoveryAdapter runs as a
// discovery job (profile kind `integration`) and its run is a `discovery_run` with a
// `connection_id`. One scheduler, one provenance model.
~~~

Keep async cancellation, bounded execution, typed errors, timeouts and scope context explicit.
Do not pass database connections or unrestricted application state into plugins.

### 6.4 Service and fingerprint domain types

Evaluate overlap with the existing model before adding entities:

- ServiceEndpoint: endpoint address/reference, transport, port or protocol-specific locator,
  org/site scope and validity interval.
- ServiceObservation: source observation that a protocol/service responded at an endpoint.
- ServiceEvidence: typed, size-limited evidence such as handshake, banner hash, HTTP metadata,
  TLS certificate metadata, SNMP identity fields or API response markers.
- FingerprintSignature: versioned declarative rule with match conditions, exclusions, confidence
  contribution and supported product/version range.
- FingerprintAssessment: candidate product/platform/version, confidence, status, evidence
  references and signature-set version.

Reconcile these concepts with existing Service, ServiceEndpoint and Observation definitions in
DOMAIN_MODEL.md and DATABASE_DESIGN.md. Do not create duplicate tables or parallel models.

A service endpoint is not a device identity. A service may be exposed on several endpoints, and an
endpoint may be reclassified over time. Preserve assessment history and evidence provenance.

### 6.5 Fingerprinting pipeline

1. Run as a persisted step after reconciliation of a completed discovery run (never driven by the lossy in-memory bus).
2. Normalize protocol and endpoint facts.
3. Apply inexpensive deterministic signatures first (protocol markers, TLS metadata, HTTP headers).
4. Deeper or authenticated identification needs new evidence: it is requested as a discovery job (`http_probe`, `tls_probe`, `banner_grab` adapters) under scope and profile policy. The fingerprint step itself never performs I/O.
5. Aggregate independent evidence with documented confidence rules.
6. Emit candidate assessments with evidence references and signature version.
7. Reconcile assessments with manual assertions and prior assessments.
8. Ask Plugin Registry for compatible plugin descriptors.
9. Publish a suggestion event; never install or connect automatically.

Port numbers are hints, never proof. Untrusted banners and payloads are data, not instructions.
Bound input length, parser depth, CPU/time and decompression. Do not execute Nmap NSE scripts or
arbitrary probes supplied by plugins. Raw response payloads are not stored long-term by default;
retain hashes and redacted structured evidence where sufficient. Lower-confidence or older
assessments cannot overwrite manual verification.

### 6.6 Plugin manifest and compatibility contract

Define a versioned manifest schema with at least:

- manifest schema version, stable plugin ID, name, semantic version and description.
- publisher/authors, license, homepage and repository.
- plugin API version and minimum/optional maximum Constellation version.
- execution mode, artifact reference, platform and architecture support.
- supported products, protocols and fingerprint identifiers.
- capabilities, requested permissions and configuration schema.
- dependencies, checksums, signature metadata and release provenance.
- health check, maintenance/support status and security advisory metadata.

Validate manifests against a pinned schema. Reject incompatible API versions, dependency
conflicts, path traversal, oversized artifacts and untrusted executable formats. The manifest
declares requested permissions; the host enforces the administrator-granted subset.

### 6.7 Hybrid runtime model

Built-in adapters/plugins are compiled into the Constellation binary and use internal Rust traits.
They remain subject to capability and scope checks.

External community plugins execute out of process behind a versioned, typed RPC contract. The
host launches only an artifact installed and verified by an administrator. The process receives
an explicit capability-scoped context, bounded resources and no ambient access to the database,
master key or unrestricted host filesystem.

Evaluate WebAssembly later for suitable portable plugins, but do not make it a prerequisite for
the first release. Do not load arbitrary community native libraries into the main process. A
plugin discovered on the network is never installed or executed automatically.

Keep the external runtime optional and disabled in the Edge profile until isolation and resource
costs are measured on Raspberry Pi.

### 6.8 Registry trust and lifecycle

Catalogue publication/review states:
submitted → under_review → verified | rejected; published is a separate flag (a published release may be unverified and is shown as such); any state → revoked.

Local plugin and integration lifecycles: see the normative state-machine table in [DOMAIN_MODEL.md §10.1](DOMAIN_MODEL.md#101-normative-state-machines).

These are separate state machines. Published does not necessarily mean verified; verified does
not mean installed; installed does not mean enabled; enabled does not mean connected.

Require artifact digest and publisher/release signature verification against configured trust
roots. Support key rotation, revocation, security advisories and pinned versions. Catalogue outage
must not prevent local operation. Catalogue sync is outbound, configurable and opt-in to preserve
the existing no-outbound-calls-by-default principle.

### 6.9 Integration Manager and authorization

An integration connection is a scoped, auditable configuration, not merely a discovered endpoint.
It records org/site, plugin ID/version, endpoint, credential reference, granted capabilities,
health and synchronization state.

Connection workflow:

1. Show fingerprint assessment, evidence and confidence.
2. Show compatible plugins and publisher/trust metadata.
3. Administrator selects a plugin and reviews requested permissions.
4. Administrator configures endpoint and credential reference.
5. Host validates endpoint/SSRF policy and TLS.
6. Host performs a read-only connection test.
7. Display effective permissions and target scope.
8. Administrator explicitly authorizes and enables the connection.
9. Synchronization emits observations; inventory reconciliation handles projections.
10. Administrator can pause, disconnect, rotate credentials or revoke access.

An authenticated API token does not imply write authorization. Read and write interfaces are
separate. All infrastructure writes continue through typed Operations with approval, payload-hash
binding, audit, read-back verification and rollback planning.

### 6.10 Data model additions to evaluate

Do not create these tables blindly. Reconcile them with DOMAIN_MODEL.md and DATABASE_DESIGN.md.
Likely concepts include fingerprint signature sets, fingerprint assessments and evidence links,
catalogue sources, plugin releases, installations, trust records, permission grants, integration
connections, sync runs and health events.

Scope rows by organization/site where applicable. Store secrets only in the existing vault and
retain references in integration records. Apply retention/coalescing to repeated observations.

### 6.11 API surface to reconcile with API_DESIGN.md

Candidate resources:

- GET /services and GET /services/{id}/evidence.
- GET /fingerprint-assessments and GET /fingerprint-assessments/{id}.
- GET /plugins, GET /plugins/{id} and GET /plugin-catalogue.
- Explicit admin actions to install, enable, disable, update and revoke plugins.
- GET/POST /integrations and actions to test, authorize, sync and revoke connections.

Final route names and permission codes must be reconciled with API_DESIGN.md. Mutations require
explicit permissions and idempotency where appropriate. Installation, activation, permission
grants and connection authorization are separate actions. No endpoint bypasses scan scopes, the
vault, audit or Operations.

### 6.12 Internal events

Use the existing in-process event bus initially; do not add Redis, Kafka or another broker
without measured need. Candidate typed events include ServiceDiscovered,
FingerprintAssessmentCreated/Changed, PluginCompatibilityFound, PluginInstalled/Enabled/Revoked,
IntegrationConnectionTested/Authorized, IntegrationHealthChanged and IntegrationSyncCompleted.

Events carry identifiers and metadata, not secrets or unbounded raw payloads. Persist durable
state transitions where recovery/audit requires it; the in-memory broadcast bus is not the
source of truth.

### 6.13 Security and resource constraints

- Every active probe remains within an approved scope and profile policy.
- Plugin network access is restricted to explicitly granted destinations and configured endpoints.
- Prevent SSRF, DNS rebinding, redirect escape, local-file access and credential exfiltration.
- Plugin processes receive no database credentials, vault master key or unrestricted filesystem.
- Apply per-plugin CPU, memory, execution-time, output-size and concurrency limits.
- Redact secrets; use zeroizing secret containers.
- Enforce capability grants in host code on every call.
- Keep write capabilities unavailable outside Operations.
- Sign release artifacts and verify digests before installation and updates.
- Catalogue access is outbound-only, configurable and never required for core startup.

Existing Edge budgets remain release gates. Any external runtime, signature engine or catalogue
client must be measured on Pi 4/5 before being enabled by default.

### 6.14 Test strategy and acceptance gates

- Golden tests for positive, negative, ambiguous, malformed and non-standard-port fingerprints.
- Deterministic confidence aggregation; weak/stale evidence cannot replace manual assertions.
- Manifest schema, semantic version, dependency and compatibility tests.
- Signature, digest, revoked-key and tampered-artifact tests.
- RPC contract, timeout, cancellation, crash, output-limit and resource-limit tests.
- Capability matrix tests: undeclared or ungranted access is denied.
- SSRF tests for loopback, link-local, metadata IPs, DNS rebinding and cross-host redirects.
- Simulated Docker, Proxmox, Omada and generic HTTP/TLS integration tests.
- Catalogue-offline tests proving built-in adapters and installed integrations continue to work.
- Regression tests for existing discovery, ingest, API compatibility and migrations.
- Pi footprint/startup measurements with built-in-only mode and optional external runtime.

### 6.15 Delivery sequence

1. Design audit: reconcile service concepts with existing Service/ServiceEndpoint and adapter
   contracts; no implementation in this phase.
2. Discovery foundation: preserve Nmap, complete Docker scanner, normalize endpoint observations.
3. Fingerprinting MVP: generic TCP/HTTP/TLS evidence with versioned rules and confidence.
4. Local registry: built-in descriptors and compatibility lookup; no community downloads/runtime.
5. Integration Manager MVP: read-only Docker/Proxmox/Omada lifecycle using vault, scope and audit.
6. External plugin runtime: isolated RPC process and signed artifacts, after threat-model review
   and Pi measurements.
7. Community catalogue: submission, review, signatures, revocation, advisories and offline sync.
8. Write-capable integrations: only after RBAC, vault, audit and Operations are complete.

Each step ends with tests, a footprint report and CTO approval.

### 6.16 Architecture decision status

Recommended decision for CTO approval, not a claim of implementation:

- Keep the modular monolith; build the planned adapter contract internally first (C1).
- Make fingerprinting an evidence consumer, not a scanner.
- Use built-in Rust adapters for core functionality.
- Use isolated out-of-process RPC for community extensions; evaluate WASM later.
- Keep catalogue synchronization optional and outside the runtime critical path.
- Route all imported data through observations/reconciliation.
- Keep all infrastructure writes behind Operations.

Record this as a new ADR in ARCHITECTURE_DECISIONS.md before implementation.
