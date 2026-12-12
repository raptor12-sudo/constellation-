# Database Design

> Status: **draft for CTO approval**. No migration described here has been written or run.
> The current schema (v1) is in `backend/src/store/schema.rs`.

## 1. Current state (verified)

- SQLite (rusqlite 0.44, bundled), WAL, `synchronous=NORMAL`, `foreign_keys=ON`,
  `busy_timeout=5s`.
- One connection behind a mutex, accessed through `Store::call` (`spawn_blocking`).
- Migrations are an append-only array applied by version, tracked with `PRAGMA user_version`
  (currently **1**). A database newer than the binary is refused (tested).
- Six tables: `devices`, `networks`, `interfaces`, `scans`, `logs`, `settings`.
- Retention: `logs` and `scans` are capped by row count (`query.rs`); devices are purged after
  `STALE_DAYS` offline.

## 2. Strategy

| Topic | Decision | Why | Alternatives considered |
|---|---|---|---|
| Engines | SQLite for Edge; PostgreSQL ≥ 15 for Server/Distributed central | SQLite keeps the Pi footprint; PostgreSQL brings concurrency, partitioning, roles | MySQL (no advantage), DuckDB (analytics, not OLTP), embedded KV (no SQL/relations) |
| Access layer | **Repository traits** in `domain`; one implementation per engine family | Isolates SQL dialects; services are testable with in-memory SQLite | ORM (Diesel/SeaORM): heavy generics, compile time, binary size on Pi |
| Driver | 💡 ADR-003: SQLx (both engines, async) vs rusqlite + tokio-postgres | SQLx gives one API; rusqlite is proven here and smaller | Decide after a spike measuring binary size, RAM and performance on a Pi |
| Migrations | Two directories `migrations/sqlite/` and `migrations/postgres/`, same version numbers, same logical schema; checked by a CI test comparing the resulting schemas | Dialects differ (types, partial indexes, `RETURNING`, JSON operators) | Single "portable" SQL: forces the lowest common denominator and still breaks |
| Keys | `id` = UUIDv7 stored as `BLOB(16)` (SQLite) / `uuid` (PostgreSQL) | Time-ordered (index friendly), globally unique (collectors can create rows offline), not guessable | Integer autoincrement: collisions in collector sync; ULID text: larger |
| Timestamps | `INTEGER` unix ms (SQLite) / `timestamptz` (PostgreSQL), always UTC | — | — |
| JSON | Only for adapter-specific payloads (`observation.payload`, `*.attributes`), never for queried relations | Today `devices.ports` JSON prevents querying services | — |
| Tenancy | `organization_id NOT NULL` on every scoped table, first column of most composite indexes | Isolation and index locality | Schema-per-tenant (complex migrations), DB-per-tenant (only for very large ISPs, later) |
| Deletion | Soft delete (`deleted_at`) for user-managed entities; tombstones for merged devices; hard delete only via retention jobs on time-series/observations | Preserve history (rules 7 and 10) | — |
| Large time-series | Plain tables + roll-up tables; PostgreSQL declarative partitioning by month for `metric_sample` and `observation` | No new infrastructure | TimescaleDB/InfluxDB: only with a measured need (spec §5.4) |

## 3. Logical schema (schema v2 target)

Columns abbreviated. Every table has `id` (PK, UUIDv7) unless stated otherwise. `org` means
`organization_id` (FK → organization, `ON DELETE RESTRICT`).

### 3.1 Tenancy and security

| Table | Key columns | Constraints / indexes |
|---|---|---|
| organization | name, slug | `UNIQUE(slug)` |
| site | org, name, slug, timezone | `UNIQUE(org, slug)` |
| app_user | org, username, password_hash, disabled_at, mfa_secret_ref | `UNIQUE(org, lower(username))` |
| role | org (NULL = built-in), name | `UNIQUE(org, name)` |
| permission | code (`inventory.read`, `operations.approve`…) | PK = code |
| role_permission | role_id, permission_code | PK(role_id, permission_code) |
| user_role | user_id, role_id, site_id NULL (NULL = whole org) | `UNIQUE(user_id, role_id, site_id)` |
| session | user_id, token_hash, created_at, expires_at, last_seen_at, ip, user_agent, revoked_at | `INDEX(user_id)`, `UNIQUE(token_hash)` |
| api_token | org, user_id, name, token_hash, scopes, expires_at, last_used_at, revoked_at | `UNIQUE(token_hash)` |
| credential | org, site_id NULL, name, kind (snmp_v2c, snmp_v3, ssh_password, ssh_key, api_token, docker_tls), ciphertext, nonce, key_version | `UNIQUE(org, name)`; ciphertext **never** selected by read repositories |
| audit_log | org, ts, actor_type, actor_id, action, target_type, target_id, details (JSON, redacted), ip, prev_hash, hash | Append-only (trigger forbids UPDATE/DELETE on SQLite; REVOKE on PostgreSQL); `INDEX(org, ts)` |

### 3.2 IPAM and networks

| Table | Key columns | Constraints / indexes |
|---|---|---|
| vrf | org, name, rd | `UNIQUE(org, name)`; one `is_default` per org (partial unique index) |
| vlan_group | org, site_id, name | — |
| vlan | org, site_id, group_id, vid (1–4094), name | `UNIQUE(group_id, vid)` or `UNIQUE(site_id, vid)` when group is NULL; `CHECK(vid BETWEEN 1 AND 4094)` |
| prefix | org, site_id NULL, vrf_id, prefix (text canonical + `family`, `start_bin`, `end_bin` BLOB(16)), parent_id, vlan_id, status, is_pool | `UNIQUE(vrf_id, prefix)`; `INDEX(vrf_id, start_bin, end_bin)` for containment/overlap queries (portable; no reliance on PostgreSQL `inet` operators, which can be added as an optimization) |
| ip_address | org, vrf_id, address (canonical text + `addr_bin`), status, dns_name, assigned_interface_address_id NULL | `UNIQUE(vrf_id, addr_bin)` |
| reservation | org, vrf_id, start_bin, end_bin, purpose | overlap checked in service + index |
| network_group | org, site_id, name | administrative grouping (spec "Network") |

### 3.3 Inventory

| Table | Key columns | Constraints / indexes |
|---|---|---|
| manufacturer | name, oui_prefixes (separate table `oui`) | `UNIQUE(name)` |
| device_type | code (router, switch, ap, firewall, server, workstation, printer, camera, tv, nas, iot, phone, vm, container, cloud…) | PK = code |
| device_model | manufacturer_id, name, sys_object_id | `UNIQUE(manufacturer_id, name)` |
| device | org, site_id, kind (physical/virtual/container/cloud), type_code, model_id, name, display_name (manual), status, parent_device_id, merged_into_id, assertion_levels (JSON map field→level), first_seen, last_seen, deleted_at | `INDEX(org, site_id, status)`, `INDEX(merged_into_id)` |
| device_identifier | org, device_id, scheme, value (normalized), strength, active, first_seen, last_seen | **Partial unique** `UNIQUE(org, scheme, value) WHERE active` (both engines support partial indexes); `INDEX(device_id)` |
| device_os | device_id, family, name, version, source, confidence, assertion_level, observed_at | `UNIQUE(device_id)` current + history in change_event |
| interface | org, device_id, name, if_index, kind, mac, mac_flags, speed_bps, mtu, admin_status, oper_status, parent_interface_id, vlan_mode, untagged_vlan_id, first_seen, last_seen | `UNIQUE(device_id, name)` (name synthesized when unknown); `INDEX(org, mac)` |
| interface_vlan | interface_id, vlan_id, tagged | PK(interface_id, vlan_id) |
| interface_address | org, interface_id, address_bin, family, prefix_len, vrf_id, valid_from, valid_to NULL, source, confidence | `INDEX(org, address_bin) WHERE valid_to IS NULL`; at most one open row per `(interface_id, address_bin)` (partial unique) |
| service_endpoint | org, vrf_id, addr_bin, interface_address_id NULL (resolved by reconciliation), proto (tcp/udp), port, state, first_seen, last_seen | `UNIQUE(org, vrf_id, addr_bin, proto, port)`; may exist before a device is known (shared IPs, VIPs) |
| service | endpoint_id, locator ('' or SNI/HTTP host), name, product, version, extra, cpe, confidence, assessment_id NULL, assertion_level, observed_at | `UNIQUE(endpoint_id, locator)` current projection; history in fingerprint_assessment + change_event |
| tag / device_tag | org, name / device_id, tag_id | `UNIQUE(org, name)` / PK pair |

### 3.4 Topology

| Table | Key columns | Constraints / indexes |
|---|---|---|
| link | org, a_interface_id, b_interface_id (a < b), layer (l1/l2/l3/virtual), kind, status, confidence, first_seen, last_seen, deleted_at | `UNIQUE(a_interface_id, b_interface_id, layer)`; `CHECK(a_interface_id < b_interface_id)` |
| topology_evidence | link_id, source (lldp, cdp, fdb_single_mac, fdb_inference, arp_l3, docker_api, hypervisor_api, manual), observation_id NULL, weight, observed_at | `INDEX(link_id)`; repository forbids a link without evidence |
| neighbor | org, local_interface_id, protocol, remote_chassis_id, remote_port_id, remote_sys_name, remote_mgmt_addr, observed_at | `INDEX(local_interface_id)` |
| mac_table_entry | org, switch_interface_id, vlan_id, mac, observed_at | time-series; `INDEX(org, mac, observed_at)`; retention job |
| route | org, device_id, vrf_id, prefix_bin/len, next_hop_bin, protocol, metric, observed_at | `INDEX(device_id)` |
| topology_snapshot | org, site_id, created_at, link_count, payload (compressed JSON), diff_from_id | — |

### 3.5 Discovery

| Table | Key columns | Constraints / indexes |
|---|---|---|
| scan_scope | org, site_id, name, include (prefixes), exclude, allowed_methods, max_pps, windows, approved_by, approved_at, auto_detected | not usable until `approved_at IS NOT NULL` |
| discovery_profile | org, site_id, name, methods (JSON of typed options), schedule (cron or interval), credential_ids, enabled | `UNIQUE(org, name)` |
| profile_scope | profile_id, scope_id | PK pair |
| discovery_job | org, profile_id NULL (manual), trigger, status, requested_by, assigned_collector_id NULL, queued_at, started_at, finished_at, error | `INDEX(status, queued_at)` for the queue |
| discovery_run | job_id, adapter, adapter_version, started_at, finished_at, targets, counts (JSON), error | `INDEX(job_id)` |
| observation | org, site_id, run_id, kind, subject_key (normalized MAC/IP/chassis), payload JSON, payload_hash, confidence, first_observed, last_observed | `INDEX(org, subject_key, last_observed)`, coalescing lookup `INDEX(org, kind, subject_key, payload_hash)`, `INDEX(run_id)`; partitioned monthly on PostgreSQL |
| reconciliation_event | org, ts, kind, device_ids, identifier_ids, rationale, reversible_payload, actor | `INDEX(org, ts)` |
| change_event | org, ts, entity_type, entity_id, field, old_value, new_value, cause_type (observation/user/operation), cause_id | `INDEX(org, entity_type, entity_id, ts)` |

### 3.6 Monitoring, configuration, operations, collectors

| Table | Key columns | Notes |
|---|---|---|
| metric_definition | org, subject_type, subject_id, name, unit, source, interval_s | `UNIQUE(subject_type, subject_id, name)` |
| metric_sample / metric_5m / metric_1h | metric_id, ts, value (or min/avg/max/count) | PK(metric_id, ts); `WITHOUT ROWID` on SQLite |
| alert_rule | org, scope, expression (typed JSON), severity, enabled | — |
| alert | org, rule_id, subject_type, subject_id, state, opened_at, acked_by, resolved_at | partial unique: one open alert per (rule, subject) |
| alert_event | alert_id, ts, kind, details | — |
| security_finding | org, kind (ip_conflict, new_device, exposed_service, weak_snmp…), subject, severity, status, first_seen, last_seen | — |
| config_backup | org, device_id, ts, sha256, size, content (encrypted if secrets detected), adapter | `UNIQUE(device_id, sha256)` |
| config_diff | from_backup_id, to_backup_id, diff (unified), summary | — |
| operation | org, site_id, kind, target_device_id, target_ref, payload JSON, payload_hash, before_state, expected_after, impact, rollback_plan, status, version, requested_by, expires_at | `INDEX(org, status)`; optimistic locking on `version` |
| operation_approval | operation_id, approver_id, decision, payload_hash, ts, comment | approval valid only if `payload_hash` matches |
| operation_execution | operation_id, attempt, started_at, finished_at, result, after_state, error, collector_id | — |
| collector | org, site_id, name, status, version, public_key_fingerprint, last_heartbeat_at | `UNIQUE(org, name)` |
| collector_registration | collector_id, enrollment_token_hash, expires_at, used_at | single use |
| collector_heartbeat | collector_id, ts, load, queue_depth, version | retention 7 days |
| collector_job | collector_id, job_id, leased_until, attempts | lease-based dispatch |
| setting | org NULL, key, value | replaces `settings`; NULL org = instance level |
| journal_log | org NULL, ts, level, source, message | renamed `logs`, capped as today |

## 4. Migration from schema v1 (non-destructive plan)

```mermaid
flowchart LR
  v1["Schema v1<br/>(v0.1.x)"] -->|"migration 2<br/>additive: new tables only"| v2a["v2a: old + new tables"]
  v2a -->|"backfill (in transaction,<br/>idempotent, on startup)"| v2b["v2b: data copied,<br/>old tables read-only"]
  v2b -->|"legacy /api served<br/>from new tables via views/adapters"| v2c["v2c: switch reads"]
  v2c -->|"migration N, after 2 releases<br/>and explicit approval"| v3["drop v1 tables"]
```

Rules:

1. **Additive first.** Migration 2 only *creates* tables. v1 tables stay until a later release
   approved by the CTO.
2. **Backup before migrating.** The binary copies `constellation.db` to
   `constellation.db.bak-v1-<ts>` (using SQLite `VACUUM INTO`) before applying migration 2. The
   Pi updater already keeps the previous binary, so a rollback is: stop, restore the file, put the
   old binary back.
3. **Backfill mapping:**
   - one default `organization` and one `site` ("Default");
   - each `devices` row becomes a `device` plus its identifiers (`mac:` → MAC, `ip:` → IP,
     `ctr:` → container name);
   - each `interfaces` row becomes an `interface` (keyed by device + MAC/iface name) plus an
     `interface_address`;
   - each `networks` row becomes a `prefix` (subnet) or a docker-network record;
   - each `devices.ports` JSON entry becomes a `service_endpoint` plus a `service`;
   - `settings` becomes `setting`; `logs` becomes `journal_log`;
   - the subnets from the settings become one approved `scan_scope` (auto-approved, marked
     `auto_detected`) so that behaviour is unchanged.
4. **Compatibility test:** the 9 existing API integration tests must pass against the v2 schema
   unchanged, through the legacy routes.
5. **Down-migrations** are not supported (same as today). Rollback means restoring the backup,
   which is documented and tested in CI (upgrade v1 → v2, restore, start the v0.1 binary).

## 5. SQLite vs PostgreSQL: known differences to handle

| Topic | SQLite | PostgreSQL | Handling |
|---|---|---|---|
| UUID | BLOB(16) | `uuid` | Repository codec |
| Time | INTEGER ms | `timestamptz` | Repository codec |
| Booleans | INTEGER 0/1 | `boolean` | Codec |
| Partial indexes | ✅ | ✅ | Same intent, dialect SQL |
| Upsert | `ON CONFLICT … DO UPDATE` | same | Mostly portable |
| `RETURNING` | ✅ (≥ 3.35) | ✅ | Allowed |
| JSON | JSON1 functions | `jsonb` | Only read whole payloads; no JSON queries in hot paths |
| Concurrency | single writer | MVCC | Services must not rely on serialized writes; use explicit transactions + optimistic locks |
| Append-only enforcement | triggers | REVOKE + triggers | Both tested |
| Partitioning | none (retention deletes in batches) | monthly partitions | Retention job abstraction |

**Test requirement:** the full repository test suite runs against both engines in CI before
PostgreSQL is declared supported (spec §5.4).

## 6. Edge sizing estimate (to verify in phase 1 spike)

For 500 devices × 3 addresses, fast scan every 5 min, 7-day observation retention:
~150 observations per run × 288 runs/day × 7 days ≈ 300 k rows × ~200 B ≈ **60 MB**. That is
acceptable on a Pi SD card, but it argues for **coalescing**: an unchanged observation only
updates `last_seen` on the previous identical observation instead of inserting. With coalescing
the estimate drops below 5 MB. **Coalescing is the default.**


## 7. Service fingerprinting and plugin persistence candidates

These are logical additions for schema review, not a finalized migration. Reconcile names and
relationships with existing service, service_endpoint and observation tables before creating
anything. Avoid duplicating service facts already represented.

| Candidate table | Key data | Constraints / notes |
|---|---|---|
| fingerprint_signature_set | version, source, digest, published_at, status | Immutable versioned rule set; active version explicit |
| fingerprint_assessment | org, site, endpoint/service reference, candidate, product, version, confidence, status, signature_set_id, assessed_at | Historical assessments retained; index by endpoint/time and candidate |
| fingerprint_assessment_evidence | assessment_id, observation_id, evidence_kind, weight | FK to source observation; no detached evidence |
| plugin_catalogue_source | source identity, enabled, trust policy, last_sync_at | Optional; not required for core startup |
| plugin_release | plugin_id, version, manifest, artifact_digest, signature, publisher, compatibility, review_status, revoked_at | Unique plugin/version; immutable release metadata |
| plugin_installation | plugin_id, version, artifact reference, verified_at, installed_at, enabled_at, state | Local installation distinct from catalogue publication |
| plugin_permission_grant | installation_id, org, site, capability, granted_by, granted_at, revoked_at | Explicit host-side grant; scoped and revocable |
| integration_connection | org, site, plugin_id, version, endpoint, credential_id, state, granted_capabilities, created_by | Credential is a vault reference only; endpoint validated |

Persistence rules:
- No secret material, master keys, bearer tokens or private keys in these tables.
- Plugin artifacts are stored outside the database in a controlled directory; rows store digest
  and storage reference.
- Catalogue metadata and local installation state remain distinct.
- Every tenant-owned row is organization-scoped; site scope is required where applicable.
- Use foreign keys/compound constraints to prevent cross-organization references.
- Retention for assessments, sync runs and health events is bounded and tested on Edge.
- Migration remains additive-first and preserves the v1 compatibility/backup plan.

Corrections after the architecture audit:
- No `integration_sync_run`: a sync is a `discovery_run` with `connection_id`. No
  `integration_health_event`: health is a status column + `change_event` (or a monitoring check).
- `fingerprint_signature_set`, `plugin_catalogue_source` and `plugin_release` are **deferred** to
  the catalogue milestone; until then the assessment stores a `rule_set_version` string.
- `plugin_installation` is **instance-level** (superadmin); enablement and permission grants are
  per org/site.
- `fingerprint_assessment_evidence.observation_id` is `ON DELETE SET NULL` and the row keeps an
  evidence digest + redacted summary, so observation retention still works.
- `integration_connection` has a default site plus `site_mapping(connection_id, remote_scope,
  site_id)`; unmapped resources go to an "Unassigned" site.
