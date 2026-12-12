# Architecture Decisions

> Format: lightweight ADRs. **Status values:**
> - *Accepted (v0)*: already implemented and in force; see also [`/DECISIONS.md`](../../DECISIONS.md).
> - *Proposed*: recommended by engineering, **awaiting CTO approval**; nothing implemented.
> - *Open*: needs information or a spike before a recommendation.
>
> Every major recommendation states why it is necessary and which alternatives were considered.

## Index

| ADR | Title | Status |
|---|---|---|
| 000 | v0 decisions remain in force | Accepted (v0) |
| 001 | Evolve the existing codebase as a modular monolith; no rewrite | Proposed |
| 002 | Cargo workspace to enforce module boundaries | Proposed |
| 003 | Persistence: repository traits; driver choice by spike (SQLx vs rusqlite + tokio-postgres) | Open |
| 004 | Frontend: migrate to React + TanStack Query, incrementally | Proposed, **conflicts with SPEC v0** |
| 005 | Surrogate UUIDv7 keys + DeviceIdentifier table | Proposed |
| 006 | Observations + projections (not full event sourcing) | Proposed |
| 007 | `/api/v1` alongside a frozen legacy `/api` | Proposed |
| 008 | Organization/site scope on every object from schema v2 | Proposed |
| 009 | OpenAPI generated with `utoipa` | Proposed |
| 010 | Scan scope authorization enforced in the discovery engine | Proposed |
| 011 | Credential vault: envelope encryption (XChaCha20-Poly1305) | Proposed |
| 012 | TLS: optional built-in rustls + reverse-proxy guide | Proposed |
| 013 | Protocol libraries: SNMP (open), SSH (`russh`) | Open |
| 014 | Operations engine: typed operations, approval bound to payload hash | Proposed |
| 015 | Metrics in the main DB with roll-ups; no TSDB for now | Proposed |
| 016 | Collectors: same binary, outbound mTLS, job leasing | Proposed |
| 017 | Separate append-only audit log from the operational journal | Proposed |
| 018 | Server-side sessions; HttpOnly cookie for the UI | Proposed |
| 019 | Hybrid plugin architecture and community catalogue (split into 019a/b/c for approval) | Proposed |
| 020 | Fingerprinting is evidence evaluation, not discovery execution | Proposed |
| 021 | External plugin sandbox and host-mediated I/O | Proposed |
| 022 | Plugin RPC protocol | Proposed |
| 023 | Catalogue supply-chain security | Proposed |

---

## ADR-000: v0 decisions remain in force (Accepted)

The decisions logged in `/DECISIONS.md` (single binary with embedded UI, rusqlite + versioned
migrations, nmap via argv, scanners never touch the DB, no outbound calls, light default theme,
Pi deployment, self-tagging releases) stay valid until an ADR below supersedes them explicitly.

## ADR-001: Evolve, do not rewrite (Proposed)

- **Context:** v0.1.0 has a small, clean, well-tested core (57 tests, clippy-clean, strict
  layering "only ingest writes"). The platform needs a much larger domain.
- **Decision:** keep the binary, runtime (tokio/axum), auth primitives, nmap adapter, event bus,
  release pipeline and installer. Grow by adding modules and progressively replacing the v1
  schema/ingest behind tests.
- **Why:** a rewrite would discard working, tested behaviour (identity rules, nmap parsing,
  Pi packaging) and delay value by months, and there is no structural defect that requires it.
- **Alternatives:**
  - Greenfield rewrite: rejected, high risk and no technical need.
  - Microservices from day one: rejected; it breaks the Pi footprint, adds operational burden,
    and nothing has been measured that needs it.
- **Consequence:** the legacy API and schema coexist with the new ones for a transition period.

## ADR-002: Cargo workspace (Proposed)

- **Decision:** split into crates `domain`, `store`, `discovery`, `inventory`, `topology`,
  `ipam`, `monitoring`, `configuration`, `operations`, `security`, `collectors`, `adapters-*`,
  `api`, `app`. Crates are created only when their phase starts. Phase 1 creates `domain`,
  `store`, `discovery`, `inventory`, `security`, `api` and `app`.
- **Why:** module boundaries enforced by the compiler (no cycles, no accidental `use` of
  `store` internals from `api`). Faster incremental builds. Features per crate for the Edge build.
- **Alternatives:**
  - Modules inside one crate with lint rules: weaker, since boundaries rot.
  - Separate repositories: unnecessary overhead.
- **Risk:** churn in imports. It is mitigated by doing the split as a pure move with all tests
  unchanged.

## ADR-003: Persistence layer (Open, spike in phase 1)

- **Context:** the specification prefers SQLx and requires PostgreSQL support. Today:
  rusqlite (sync, bundled SQLite, one mutex-guarded connection) works well on the Pi.
- **Options:**
  1. **SQLx** for SQLite and PostgreSQL. One async API, pooling, optional compile-time checks
     (offline mode). Cons: its SQLite driver runs on a worker thread per connection; binary size
     and RAM unknown on the Pi; compile-time macros need care in CI.
  2. **rusqlite + tokio-postgres** behind repository traits. Keeps proven Edge behaviour; two
     implementations to maintain.
  3. **ORM (Diesel/SeaORM).** Rejected: heavier generics, binary size, and less control over
     dialect-specific SQL.
- **Decision rule:** prototype three repositories (device read/list, observation append with
  coalescing, reconciliation transaction) with options 1 and 2. Measure binary delta, idle and
  peak RSS, and write/read throughput on a Pi 5. Choose SQLx unless it costs more than +3 MB
  binary or +10 MB RSS, or is slower than 0.7× on the Pi.
- **Regardless of the outcome:** repository traits in `domain`, per-dialect migration
  directories, and the same test suite on both engines.

## ADR-004: Frontend framework (Proposed; conflicts with SPEC v0)

- **Context:** SPEC v0 explicitly chose "Vite + TypeScript + Cytoscape, **no framework**", and
  the current UI (~3 000 lines) follows it. The platform specification asks for React +
  TanStack Query. The current mission forbids changing frontend architecture without approval.
- **Recommendation:** adopt **React + TanStack Query** starting in phase 3, when the UI gains
  dense CRUD screens (IPAM, approvals, RBAC, alert rules, forms with validation). Migrate
  **incrementally**: the router hosts React screens next to the existing vanilla views. The
  Cytoscape graph module (`frontend/src/graph/*`) is already framework-agnostic and gets wrapped,
  not rewritten. Design tokens (`design/tokens.json` → CSS variables) are reused as they are.
- **Why:** at platform scale, hand-written DOM code for server-state caching, pagination,
  optimistic updates and form state becomes the main source of bugs. TanStack Query solves server
  state, and React has the deepest pool of contributors and accessible component libraries.
- **Alternatives:**
  - Stay vanilla: lightest (~19 kB gzip main chunk today), but the cost grows with every screen.
  - Preact + signals: about 4 kB, but a smaller ecosystem for data-dense tables.
  - Svelte/Solid: excellent footprint, but not requested and fewer contributors.
- **Cost:** about +45 kB gzip (React + ReactDOM + TanStack Query). This is acceptable: the
  bundle is served from the device over the LAN, and the Cytoscape chunk is already 177 kB gzip.
- **Needs:** explicit CTO approval that this supersedes SPEC v0 §2/§9 for the platform.

## ADR-005: Surrogate keys and identifiers (Proposed)

- **Decision:** UUIDv7 primary keys for all entities. Identity evidence lives in
  `device_identifier(scheme, value, strength, active)`. The current semantic IDs (`mac:…`, `ip:…`,
  `ctr:…`) become identifiers during the backfill.
- **Why:**
  - an ID that encodes the identity rule cannot change when better evidence (serial, chassis ID)
    arrives;
  - merges currently delete rows, which breaks history;
  - collectors need to create IDs offline without collisions.
- **Alternatives:**
  - Integer autoincrement: collisions across collectors, and guessable.
  - Keep semantic IDs and add aliases: complex and still irreversible.
  - ULID: equivalent to UUIDv7, but UUIDv7 has native PostgreSQL support.

## ADR-006: Observations and projections (Proposed)

- **Decision:** adapters emit observations, which are stored with coalescing and retention.
  Reconciliation maintains projection tables plus `change_event` and `reconciliation_event`.
- **Why:** this meets domain rules 7, 8 and 10 (history, protected manual data, reversible
  merges) and gives provenance and confidence for every fact.
- **Alternatives:**
  - Full event sourcing (rebuild state from events): too heavy for the Pi and complex to migrate.
  - Overwrite in place (today): no history.

## ADR-007: API versioning and compatibility (Proposed)

- **Decision:** new `/api/v1` with RFC 9457 errors, cursor pagination and OpenAPI. Legacy
  `/api/*` is frozen and served from the new model until the UI no longer uses it. Removal
  happens one release after deprecation headers, with approval.
- **Why:** this preserves working features (installed Pis and scripts using `/api/state`) while
  letting the API contract diverge from the old document-style endpoint.
- **Alternative:** evolve `/api` in place. Rejected, because it breaks existing clients silently.

## ADR-008: Tenancy from schema v2 (Proposed)

- **Decision:** `organization_id NOT NULL` on every scoped table, plus `site_id` where
  meaningful. Repositories require a `Scope` argument. The Edge profile has one default org and
  site, created by the migration.
- **Why:** adding tenancy later means touching every query and index; adding it now costs little.
- **Alternatives:**
  - Schema-per-tenant or DB-per-tenant: stronger isolation, but migrations get much harder.
    Kept as an option for very large ISP tenants later.

## ADR-009: OpenAPI with `utoipa` (Proposed)

- **Why:** derive macros keep the spec next to the code and have no runtime cost; the spec is
  validated in CI.
- **Alternatives:**
  - Hand-written YAML: drifts from the code.
  - `aide`: viable, smaller community.
- The documentation viewer must be embedded, not loaded from a CDN (offline rule).

## ADR-010: Scan scope authorization in the engine (Proposed)

- **Decision:** a target outside an approved scope is rejected inside the discovery engine.
  Auto-detected scopes need an explicit approval: a one-click confirmation in the Edge setup
  wizard, and admin approval on the Server profile.
- **Why:** "never scan outside authorized scopes" must hold for every entry point (API,
  scheduler, workflows, collectors). Today it is implicit.
- **Alternative:** check in API handlers only. Rejected, because the scheduler and collectors
  would bypass it.

## ADR-011: Credential vault (Proposed)

- **Decision:**
  - envelope encryption: a master key outside the DB wraps one DEK per org;
  - XChaCha20-Poly1305 with AAD bound to org, credential and kind;
  - `chacha20poly1305` and `zeroize` crates (RustCrypto, the same family as the `hmac`, `sha2`
    and `argon2` crates already used).
- **Why:** device credentials (SNMPv3, SSH) are the most sensitive data in the system.
- **Alternatives:**
  - OS keyring: unavailable on a headless Pi.
  - HashiCorp Vault: an external dependency; could be an optional backend later.
  - AES-GCM: fine, but its random 96-bit nonces are riskier than XChaCha's 192-bit ones.

## ADR-012: TLS (Proposed)

- **Decision:** optional built-in TLS (`rustls`, cargo feature `tls`, certificate files or a
  self-signed certificate generated at install) plus a documented reverse-proxy setup. TLS is
  required on the Server profile.
- **Why:** many Pi users have no reverse proxy, and credentials must not travel in clear.
- **Alternatives:**
  - Reverse proxy only (today's documentation): leaves most homelab installs in clear.
  - ACME: needs outbound access and public DNS; possible later for Server.

## ADR-013: Protocol libraries (Open)

- **SNMP:** spike in phase 2 comparing maintained pure-Rust crates against the net-snmp CLI via
  argv. Criteria:
  - v3 authPriv (SHA-2/AES);
  - bulkwalk performance;
  - BER robustness under fuzzing;
  - binary size;
  - maintenance activity.
- **SSH:** `russh` (pure Rust, async, maintained). The alternative, `ssh2` (libssh2 C
  bindings), complicates the static musl cross-build.
- No crate is added before the spike results are reviewed.

## ADR-014: Operations engine (Proposed)

- **Decision:**
  - typed operations;
  - the state machine of DOMAIN_MODEL §6;
  - approvals bound to `payload_hash`;
  - optimistic locking;
  - before state re-checked at execution;
  - read-back verification;
  - a blast-radius guard.
  Adapters expose separate read and write traits, and only the executor holds write handles.
- **Why:** this is the spec's "human-approved operations" requirement and the only safe way to
  offer administration.
- **Alternatives:**
  - Free-form CLI with approval: rejected, because injection and impact cannot be validated.
  - Ansible/Nornir external runner: heavy Python dependency, and it breaks the Pi footprint. It
    could be an optional integration later.

## ADR-015: Metrics storage (Proposed)

- **Decision:** `metric_sample` plus 5-minute and 1-hour roll-up tables in the main DB, with
  retention jobs; monthly partitions on PostgreSQL.
- **Why:** the spec requires no TSDB without a measured need. Estimated Edge load (500 interfaces
  × 4 counters / 60 s ≈ 33 samples/s) is comfortable for SQLite in WAL with batched inserts.
- **Revisit when:** a Server deployment sustains more than 20k samples/s, or roll-up queries
  exceed the latency targets.

## ADR-016: Collectors (Proposed)

- **Decision:** the same binary in `MODE=collector`:
  - enrollment with a single-use token and a CSR;
  - mTLS, outbound only;
  - lease-based job pull;
  - idempotent result batches;
  - a local SQLite spool.
- **Why:** remote sites rarely allow inbound connections. One binary means one release pipeline
  and identical adapters.
- **Alternatives:**
  - A message broker (NATS/Kafka): a new infrastructure dependency without a measured need.
  - Push from central to collectors: needs inbound firewall rules.

## ADR-017: Audit log separate from journal (Proposed)

- **Decision:** a new append-only, hash-chained `audit_log`. The existing `logs` journal stays an
  operational ring buffer.
- **Why:** forensic integrity and retention differ from operational logging.

## ADR-018: Sessions (Proposed)

- **Decision:**
  - server-side sessions with hashed opaque tokens;
  - an HttpOnly + `SameSite=Strict` cookie for the web UI, with CSRF tokens on unsafe methods;
  - bearer API tokens for automation;
  - short-lived SSE tickets.
- **Why:** this closes findings S2 and S3 (tokens cannot be revoked, token in `localStorage`
  and URLs).
- **Alternative:** keep stateless HMAC tokens with a deny-list. It is simpler, but the deny-list
  is server state anyway, and the localStorage XSS exposure remains.


## ADR-019: Hybrid plugin architecture and community catalogue (Proposed)

**Status:** Proposed for CTO approval. Product direction HYBRID + ALL + COMMUNITY has been
selected; detailed runtime and trust implementation still require review.

- **Context:** Constellation needs broad service/platform discovery and specialized integrations
  without sacrificing the lightweight Edge profile, modular monolith or security boundary.
- **Decision:** extend the planned adapter contract (not implemented yet; it is first built and proven internally, see C1 of ARCHITECTURE_AUDIT_REPORT). Built-in adapters remain compiled into the
  binary and use internal Rust traits. External plugins use a versioned typed RPC contract in
  isolated processes. Plugin Registry tracks descriptors, compatibility, provenance, signatures,
  lifecycle and revocation. Integration Manager owns scoped connections, credential references,
  capability grants, health and sync.
- **Fingerprinting:** an evidence consumer evaluates observations and emits versioned assessments.
  It is not an independent scanner and never auto-installs or connects plugins.
- **Catalogue:** community submissions are permitted, but publication is not trust. Manifest
  validation, publisher provenance, digest/signature verification, review state, permission
  review, revocation and advisories are required. Catalogue availability is not required at runtime.
- **Security:** no arbitrary native dynamic libraries in the main process; no plugin access to the
  DB/master key/unrestricted filesystem; host-enforced least privilege; imports become observations;
  infrastructure writes remain behind Operations.
- **Alternatives:** built-in-only adapters do not provide an extensible ecosystem; unrestricted
  native dynamic loading is rejected due to process compromise risk; a microservice per plugin is
  operationally excessive; WASM remains a possible later sandbox, not a first-release dependency.
- **Consequences:** artifact signing, isolation, lifecycle and support responsibilities increase.
  External runtime stays optional/disabled on Edge until resource and security tests pass.
- **Implementation gate:** reconcile data/API models, threat model and plugin RPC contract; obtain
  CTO approval before runtime implementation.

## ADR-020: Fingerprinting is evidence evaluation, not discovery execution (Proposed)

- **Context:** service/product identification needs to combine protocol observations without
  creating duplicate scanners or trusting weak port/banner heuristics.
- **Decision:** fingerprinting consumes observations, emits historical assessments linked to
  evidence and versioned signatures, and respects assertion precedence. Active probes remain
  exclusively in Discovery and its approved scopes.
- **Alternatives:** an independent fingerprint scanner duplicates scope, scheduling and audit
  controls; port-only service mapping overstates certainty. Both are rejected.
- **Consequences:** service evidence and assessment history need bounded persistence and fixtures.

**Approval split of ADR-019:** 019a = local registry of built-in descriptors + Integration Manager
(read-only); 019b = external plugin runtime (requires ADR-021/022, after phase 6); 019c = community
catalogue (requires ADR-023). Each part is approved separately.

## ADR-021: External plugin sandbox and host-mediated I/O (Proposed)

- **Context:** a child process inherits the service's network, filesystem and identity; the service
  runs as root today. Out-of-process alone is crash isolation, not security isolation.
- **Decision:** no external plugin runs until all of the following exist:
  1. the service runs non-root (finding S6), and plugins are launched through a minimal privileged
     launcher or `systemd-run` transient units;
  2. one unprivileged user per plugin;
  3. an empty network namespace: **all network I/O goes through host capability calls**
     (`http_request`, `tcp_probe`…), where the host enforces scope, SSRF policy, pinned DNS,
     redirects, TLS and quotas;
  4. Landlock + seccomp; read-only artifact directory; no access to DB, vault or master key;
  5. cgroup v2 limits (`MemoryMax`, `CPUQuota`, `TasksMax`) and a cap on concurrent plugins.
- **Consequences:** unsupported in the container image v1 and on collectors until a dedicated ADR;
  disabled by default on Edge. Escape tests (socket, file read, fork bomb) must all fail.
- **Alternatives:** `dlopen` (rejected: no isolation, unreliable with static musl); WASM (same
  host-mediated capability contract, evaluated by spike; engine escape = host compromise).

## ADR-022: Plugin RPC protocol (Proposed)

- **Decision:** stdio, length-prefixed frames ≤ 1 MiB, serde (JSON first, CBOR optional),
  version handshake, deadline per call, explicit cancel message, back-pressure, streamed
  observation batches, host capability calls as defined in ADR-021. No gRPC without measured need.
- **Gate:** derived only after the internal DiscoveryAdapter is proven on three adapters.

## ADR-023: Catalogue supply-chain security (Proposed)

- **Decision:** signed index with monotonic version and expiry (TUF-like roles), ed25519 offline
  signatures, threshold-signed root, embedded revocation list applied offline, pinned versions with
  N-1 kept for rollback. Fingerprint rules accepted only from built-in or the official root.
  Suggestions only list verified plugins. Any update adding a capability requires re-authorization.
- **Open:** catalogue governance (operator, reviewers, security response time).
