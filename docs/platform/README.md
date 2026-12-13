# Constellation Platform Specification

This folder aligns the target **Constellation Network Management Platform** (Master Specification
v1.0) with the real **v0.1.0** repository. It is a specification, not an implementation: nothing
described here as *target* exists yet unless it is marked ✅.

| # | Document | Content |
|---|---|---|
| 1 | [PRODUCT_REQUIREMENTS.md](PRODUCT_REQUIREMENTS.md) | Vision, personas, requirements, **feature matrix**, **gap analysis** |
| 2 | [TECHNICAL_REQUIREMENTS.md](TECHNICAL_REQUIREMENTS.md) | Current architecture audit, target architecture, modules, non-functional requirements |
| 3 | [DOMAIN_MODEL.md](DOMAIN_MODEL.md) | Entities, invariants, identity reconciliation, evidence and confidence |
| 4 | [DATABASE_DESIGN.md](DATABASE_DESIGN.md) | Tables, keys, indexes, retention, SQLite/PostgreSQL strategy, migration from schema v1 |
| 5 | [API_DESIGN.md](API_DESIGN.md) | `/api/v1` conventions, resources, errors, pagination, compatibility with the current API |
| 6 | [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) | Current security assessment, threat model, RBAC, credentials, scan authorization, operations |
| 7 | [INTEGRATION_STRATEGY.md](INTEGRATION_STRATEGY.md) | Adapter model for discovery, monitoring, configuration and platforms |
| 8 | [DEPLOYMENT_ARCHITECTURE.md](DEPLOYMENT_ARCHITECTURE.md) | Edge, Server and Distributed profiles, collectors, upgrades |
| 9 | [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md) | Phases 0–8 with deliverables, acceptance criteria and tests |
| 10 | [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md) | ADRs: accepted facts and **proposals awaiting approval** |
| 11 | [MAP_SPECIFICATION.md](MAP_SPECIFICATION.md) | Network map: visual vocabulary, level of detail, Compose grouping, layout, interactions |
| 12 | [NETWORK_INTELLIGENCE_PLAN.md](NETWORK_INTELLIGENCE_PLAN.md) | 💡 Schema v3 and modules for ARP, passive fingerprinting, mDNS/SSDP, LLDP/SNMP, TLS, Blue Team rules |

## Status legend (used everywhere)

| Mark | Meaning |
|---|---|
| ✅ | **Implemented and verified** in the repository (code read and/or test run) |
| 🟡 | **Partially implemented** (some code exists; limits stated) |
| 📄 | **Documented but not implemented** (mentioned in docs/UI, no working code) |
| 🔜 | **Planned** (in the roadmap, nothing exists) |
| 💡 | **Proposed** architectural change (requires approval) |

## Audit baseline

- Repository commit audited: `9b38ae5` (branch `main`), version `0.1.0`, audit date 2026-12-12.
- No earlier audit report exists in the repository; this is the first one.
- Checks run during the audit, none of which changed anything: `cargo test` (48 unit + 9
  integration tests, all passing), `cargo clippy --all-targets -- -D warnings` (clean),
  `cargo fmt --check` (clean).
- The original product specification is [`/SPEC.md`](../../SPEC.md) and its decision log is
  [`/DECISIONS.md`](../../DECISIONS.md). They remain valid for v0.1.x. Where the platform
  specification contradicts them (frontend framework, scope), the conflict is recorded as an ADR
  awaiting approval. It is **not** silently resolved.
