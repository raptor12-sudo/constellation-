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
