# Development Roadmap

> Status: **draft for CTO approval**. Each phase ends with a report (scope delivered,
> test results, footprint measurements on x86_64 and Pi 5, open risks) and **stops for approval**.
> Estimates assume one engineer with AI assistance. They are rough (±50%) and meant for ordering,
> not commitments.

## Overview

```mermaid
gantt
  dateFormat  YYYY-MM-DD
  axisFormat  %b
  section Foundations
  P0 Audit & spec (this)          :done,    p0, 2026-12-12, 1d
  P1 Foundations                   :         p1, after p0, 35d
  section Data
  P2 Discovery engine              :         p2, after p1, 35d
  P3 Inventory & reconciliation    :         p3, after p2, 35d
  P4 Topology & IPAM               :         p4, after p3, 45d
  section Operate
  P5 Monitoring                    :         p5, after p4, 40d
  P6 Configuration & administration:         p6, after p5, 50d
  P7 Security & automation         :         p7, after p6, 35d
  P8 Distributed collectors        :         p8, after p7, 45d
```

The dependency order is strict for P1 → P3. P4 (IPAM part) and P5 (ICMP/TCP checks) could run in
parallel with P3 if a second contributor joins. **P6 must not start before P1 security
(RBAC, vault, audit) is complete.**

A small **v0.1.x maintenance track** runs alongside, without schema changes:

- finish the Docker scanner (bollard; ingest already exists);
- build the real Docker image (placeholders today);
- add a `LICENSE` file matching `Cargo.toml`.

## Phase 0: Repository and architecture audit ✅ (this deliverable)

- Deliverables: the 10 documents in `docs/platform/`, the gap analysis and the ADR proposals.
- Acceptance: CTO reviews and approves or amends the ADRs marked *Proposed*.

## Phase 1: Architecture and foundations

**Goal:** the new skeleton is in place and v0.1.0 behaviour is unchanged.

| # | Work item | Acceptance criteria | Tests |
|---|---|---|---|
| 1.1 | Security quick wins: auth always on + first-run setup; server-side sessions (revocable); HttpOnly cookie + CSRF for UI; SSE ticket; security headers + CSP; `TRUSTED_PROXIES`; `cargo deny` + `npm audit` in CI | S1–S4, S7, S12 closed (SECURITY_ARCHITECTURE §1.2) | Integration tests: logout revokes; CSP header present; SSE rejects reused ticket; rate limit with XFF only from trusted proxy |
| 1.2 | Cargo workspace split (`domain`, `store`, `discovery`, `inventory`, `api`, `app`) moving existing code, **no behaviour change** (ADR-002) | All 57 existing tests pass unchanged; binary size within +5% | Architecture test: `api` does not depend on `store` internals |
| 1.3 | Persistence spike: SQLx vs rusqlite+tokio-postgres on 3 representative repositories (ADR-003) | Written comparison: binary size, idle RSS, insert/query throughput on a Pi 5, ergonomics. CTO decision | Bench harness committed |
| 1.4 | Repository traits + schema v2 **additive** migration + backfill from v1 + automatic pre-migration backup | Upgrading a v0.1.0 DB keeps every device, interface and port; legacy API returns the same documents | Golden test: v1 fixture DB → v2 → legacy `/api/state` equals snapshot |
| 1.5 | Users/roles/sessions tables, built-in roles, env admin migrated into `app_user`; audit log (hash-chained) | Existing `AUTH_*` env keeps working; audit chain verifies | AuthZ matrix tests (viewer cannot `POST /api/v1/discovery/jobs`) |
| 1.6 | `/api/v1` skeleton: problem details, pagination, filtering helpers, OpenAPI generation, `GET /api/v1/devices` read-only over v2 tables | OpenAPI validates in CI; cursor pagination stable under inserts | API tests for pagination edge cases |
| 1.7 | Vault (envelope encryption) + `credential` table + redaction layer | Secret never appears in API/log output | Leak test: create credential, grep logs and all API responses |
| 1.8 | Footprint gates in CI | Gates of DEPLOYMENT §6 enforced | CI job |

## Phase 2: Discovery engine

| # | Work item | Acceptance criteria |
|---|---|---|
| 2.1 | Adapter trait + registry; nmap adapters ported (`sn`, `sS/sT`, `sV`, `O`) | Same observations as v0.1.0 fixtures |
| 2.2 | Scan scopes (approval, exclusions, limits) enforced in the engine | Out-of-scope target rejected from API, scheduler and (later) collectors |
| 2.3 | Discovery profiles, persistent job queue, runs; scheduler restart-safe | Kill -9 during a job → job marked failed/requeued on restart |
| 2.4 | IPv6: `ip -j neigh`, ND cache, nmap `-6` within small prefixes | Dual-stack fixture yields v6 addresses |
| 2.5 | UDP top-N (opt-in), TCP connect adapter without nmap for checks | |
| 2.6 | Docker adapter (bollard) + events | dockerd in CI: containers/networks discovered |
| 2.7 | SNMP spike → adapter (system, interfaces, ENTITY) v2c/v3 (ADR-013) | snmpsim fixtures for 2 vendors; v3 authPriv works |
| 2.8 | Observation storage with coalescing + retention | Edge DB growth < 5 MB/week at 500 devices (synthetic) |

## Phase 3: Inventory and reconciliation

| # | Work item | Acceptance criteria |
|---|---|---|
| 3.1 | Reconciliation service replacing `ingest.rs` rules over identifiers | All 13 existing ingest behaviours preserved (tests ported) |
| 3.2 | Identifier strengths, random-MAC handling, ambiguity queue | Random-MAC phone does not merge two devices |
| 3.3 | Reversible merge/split, tombstones, reconciliation events | Merge then undo restores both devices with history |
| 3.4 | Change events + device history UI/API | IP change visible in history (UC2) |
| 3.5 | Assertion levels; manual validation protected | UC10 test |
| 3.6 | DHCP/DNS and Proxmox sources | VM UUID identity; lease-based hostname |
| 3.7 | Frontend: inventory and device detail on `/api/v1` (framework per ADR-004) | Feature parity with v0.1.0 table/details |

## Phase 4: Topology and IPAM

| # | Work item | Acceptance criteria |
|---|---|---|
| 4.1 | LLDP/CDP neighbors, FDB, Q-BRIDGE VLANs via SNMP | snmpsim 3-switch lab produces correct links |
| 4.2 | Link + evidence model, confidence, port mapping | UC3; no link without evidence (repository-enforced) |
| 4.3 | Routes, L3 topology view | |
| 4.4 | Topology snapshots + diff | |
| 4.5 | IPAM: VRFs, prefixes hierarchy, IP records, reservations, utilization, overlaps, conflicts | UC4 tests incl. IPv6 |
| 4.6 | Map: logical vs physical views, evidence on hover, clustering for large sites | 2 000 nodes < 2 s render |

## Phase 5: Monitoring

| # | Work item | Acceptance criteria |
|---|---|---|
| 5.1 | ICMP/TCP checks (native, no nmap) | 500 checks/min on Pi within CPU 15% |
| 5.2 | SNMP polling: uptime, CPU, memory, temperature, IF-MIB counters (64-bit), errors/discards | Counter wrap and reset handled (tests) |
| 5.3 | Metric storage + roll-ups + retention | Query 30-day graph < 200 ms on Edge |
| 5.4 | Alert rules, alert lifecycle, notifications (SMTP/webhook/ntfy) | UC5; flapping produces one alert |
| 5.5 | Reports (availability, top talkers by interface) | |

## Phase 6: Configuration and administration

| # | Work item | Acceptance criteria |
|---|---|---|
| 6.1 | SSH framework (russh), host-key pinning, first vendor dialects | Simulated SSH device in CI |
| 6.2 | Config backup, versioning, diff, secret masking | UC6 |
| 6.3 | Operations engine (state machine, approvals bound to payload hash, expiry, optimistic lock) | No transition outside the service (architecture test); approval invalid after edit |
| 6.4 | First typed operations: interface admin up/down, access VLAN, PoE | UC7 end-to-end on simulator, with read-back verification and rollback plan |
| 6.5 | Blast-radius guard | Refuses to shut the management interface |
| 6.6 | Approved command templates | Parameter injection tests |

## Phase 7: Security and automation

| # | Work item | Acceptance criteria |
|---|---|---|
| 7.1 | Security findings: new device, exposed services, weak SNMP, IP conflicts, config drift | |
| 7.2 | Policies (e.g. "no telnet open") evaluated on inventory | |
| 7.3 | Workflows (event/schedule triggers → notifications or *proposed* operations) | Workflow cannot reach `EXECUTING` without human approval (test) |
| 7.4 | MFA (TOTP), optional OIDC | |

## Phase 8: Distributed collectors

| # | Work item | Acceptance criteria |
|---|---|---|
| 8.1 | Collector mode, enrollment, internal CA, mTLS | Enrollment token single-use |
| 8.2 | Job leasing, result batches, idempotency, spool | UC8; network cut for 1 h → no data loss |
| 8.3 | Health, version skew, auto-update | Stale collector alert |
| 8.4 | Multi-site isolation tests | Collector of site A cannot post site B observations |
| 8.5 | PostgreSQL declared supported (if not before) | Full suite green on both engines |

## Definition of done (every phase)

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (both DB
  engines once PostgreSQL exists), `npm run build`, `cargo deny` all green.
- New public endpoints documented in OpenAPI. New decisions recorded in
  `ARCHITECTURE_DECISIONS.md`.
- Footprint report (x86_64 CI + Pi 5 manual) within budget or justified.
- User-facing docs updated (README, `docs/FONCTIONNALITES.md`) in French.
- Phase report delivered, then stop for approval.


## Service discovery and plugin roadmap overlay

This overlay refines existing phases; it does not reorder foundational dependencies or authorize
implementation before phase approval.

| Work item | Existing phase | Deliverable / gate |
|---|---|---|
| Reconcile Service/ServiceEndpoint model; define typed service evidence | Phase 1–2 | No duplicate domain/table model; migration and fixture plan reviewed |
| Normalize service observations from Nmap and native probes | Phase 2 | Existing scan fixtures unchanged; scope policy enforced |
| Complete Docker bollard scanner and event ingestion | Phase 2 | Real dockerd integration tests; existing ingest tests retained |
| Generic TCP/HTTP/TLS fingerprint MVP | Phase 2–3 | Positive/negative/ambiguous fixtures; port-only evidence never confirms product |
| Fingerprint assessment history and manual verification | Phase 3 | Strong/manual assertions cannot be overwritten |
| Built-in plugin descriptor registry and compatibility lookup | Phase 3 | No external downloads or execution in this milestone |
| Read-only Integration Manager for Docker/Proxmox/Omada | Phase 3–5 | Vault, SSRF, org/site scope, audit and observation pipeline required |
| External plugin RPC runtime | After Phase 6 (ADR-021/022 approved) | Threat-model approval, crash/timeout/capability tests and Pi measurements |
| Community catalogue submission/review/signature/revocation | After the runtime (ADR-023 approved) | Offline operation, signing-root management and incident process |
| Write-capable plugins/adapters | After Phase 6 prerequisites | RBAC, vault, audit and Operations complete; no bypass |

Do not create plugin runtime, catalogue infrastructure or new microservices during the first
discovery/fingerprinting MVP. Each milestone ends with tests, resource measurements and CTO approval.
