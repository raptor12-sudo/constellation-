# API Design

> Status: **draft for CTO approval**. Nothing under `/api/v1` exists yet.

## 1. Current API (v0.1.0, verified in `backend/src/api/mod.rs`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/api/health` | public | `{status, version, demo}` |
| GET | `/api/auth/config` | public | `{enabled}` |
| POST | `/api/auth/login` | public | `{username, password}` → `{token, expires_at}`; per-IP rate limit |
| GET | `/api/auth/me` | bearer | `{username}` |
| GET | `/api/state` | bearer | Whole state in one document (networks, devices, interfaces, last scans) |
| GET/DELETE | `/api/devices/{id}` | bearer | `id` is the semantic id (`mac:…`) |
| POST/GET | `/api/scans` | bearer | `{type: fast|deep|docker|all, targets?}`; 409 if already running |
| GET | `/api/logs` | bearer | `after_id`, `limit`, `level` |
| GET/PUT | `/api/settings`, POST `/api/settings/reset` | bearer | Runtime settings |
| GET | `/api/export?format=json|csv` | bearer | Full inventory |
| GET | `/api/events` | bearer or `?token=` | SSE: `state`, `log`, `scan`, `ping` (15 s) |

Errors: `{ "error": "<French message>" }` with 400/401/404/409/429/500. Handlers already map rows to
DTOs (`query.rs`), so internal tables are **not** exposed directly. That principle is kept.

**Compatibility policy:** the legacy `/api/*` stays frozen (no new features) and keeps working
until the frontend has fully moved to `/api/v1`. It is then removed after one release with a
deprecation header (`Deprecation: true`, `Sunset: <date>`), and only with CTO approval.

## 2. Conventions for `/api/v1`

| Topic | Convention |
|---|---|
| Base | `/api/v1`. Breaking changes → `/api/v2`; additive changes allowed in v1 |
| Format | JSON, `snake_case` fields, UTF-8; timestamps RFC 3339 UTC; IDs are UUIDv7 strings |
| Resources | Plural nouns; nested only for strict ownership (`/devices/{id}/interfaces`); otherwise filters (`/interfaces?device_id=`) |
| Scoping | Every request is evaluated in an org context (from the token). Site filtering via `site_id` query param; objects outside the caller's scope return **404**, not 403, to avoid leaking existence |
| Pagination | Cursor-based: `?limit=50&cursor=<opaque>` → `{ "data": [...], "next_cursor": "...", "has_more": true }`. `limit` ≤ 500. Cursor encodes `(sort key, id)` |
| Sorting | `?sort=last_seen,-name` (allow-listed fields per resource) |
| Filtering | Allow-listed fields: `?status=online&type=switch&q=printer&site_id=…`; CIDR filters `?in_prefix=10.0.0.0/8`; time `?since=`/`?until=` |
| Sparse fields / expansion | `?include=interfaces,services` (allow-listed) to avoid N+1 calls from the UI |
| Errors | RFC 9457 Problem Details: `{type, title, status, detail, instance, code, errors: [{field, code, message}]}`; `code` is a stable machine string (`scope_not_authorized`); `title`/`detail` localized (French by default, `Accept-Language`) |
| Validation | At the edge, with typed request structs (serde `deny_unknown_fields`); IPs/CIDRs parsed with `std::net`/`ipnet`; string length limits |
| Concurrency | `ETag` on single resources; `If-Match` required on `PATCH`/`DELETE` of user-managed objects → 412 on mismatch |
| Idempotency | `Idempotency-Key` header on `POST` that create jobs or operations (stored 24 h) |
| Async work | Long tasks return `202 Accepted` + `Location: /api/v1/discovery/jobs/{id}` |
| Rate limits | Per token and per IP; `429` + `Retry-After`; stricter on auth endpoints (existing limiter) |
| Real time | `GET /api/v1/events` (SSE), event types namespaced (`device.created`, `scan.progress`, `alert.opened`, `operation.status_changed`), `Last-Event-ID` resume from a bounded ring buffer, filtered by caller scope |
| Docs | OpenAPI 3.1 generated from code (💡 ADR-009, `utoipa`), served at `/api/v1/openapi.json`, validated in CI; no Swagger UI from a CDN (offline rule): optional embedded viewer |
| AuthN | `Authorization: Bearer <session or api token>`. SSE may use a short-lived, single-purpose `?ticket=` (replaces today's `?token=`, which exposes the long-lived token in logs) |
| AuthZ | Each handler declares a permission (`#[require("inventory.read")]`-style extractor). **Read and write permissions are distinct.** Infra-changing endpoints only create operations |

## 3. Resource catalogue

Legend: R = read permission, W = write (Constellation data), O = creates an operation (infra
change, goes through approval), A = admin.

### Tenancy and access

| Resource | Endpoints | Perm |
|---|---|---|
| Organizations | `GET/POST /organizations`, `GET/PATCH /organizations/{id}` | A (instance admin) |
| Sites | `GET/POST /sites`, `GET/PATCH/DELETE /sites/{id}` | R / W |
| Users, roles | `/users`, `/roles`, `/users/{id}/roles` | A |
| Sessions | `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `GET/DELETE /auth/sessions` | public / self |
| API tokens | `GET/POST /api-tokens`, `DELETE /api-tokens/{id}` (secret shown once at creation) | self / A |
| Credentials | `GET/POST /credentials`, `PATCH/DELETE /credentials/{id}`, `POST /credentials/{id}/test` | `credentials.manage`; responses **never** include secret material |

### Inventory, IPAM, topology

| Resource | Endpoints | Perm |
|---|---|---|
| Devices | `GET /devices`, `GET/PATCH/DELETE /devices/{id}`, `GET /devices/{id}/history`, `POST /devices/{id}/merge` (target), `POST /devices/{id}/split` | R / W |
| Identifiers | `GET /devices/{id}/identifiers` | R |
| Interfaces | `GET /interfaces`, `GET/PATCH /interfaces/{id}` (PATCH = Constellation metadata only, e.g. description override) | R / W |
| Addresses | `GET /addresses` (interface addresses, with history filter) | R |
| Services | `GET /services` (filters: port, product, exposure) | R |
| Networks / Prefixes | `GET/POST /prefixes`, `GET/PATCH/DELETE /prefixes/{id}`, `GET /prefixes/{id}/utilization`, `GET /prefixes/{id}/available?count=` | R / W |
| VRFs, VLANs | `/vrfs`, `/vlans`, `/vlan-groups` | R / W |
| IP addresses (IPAM) | `GET/POST /ip-addresses`, `PATCH/DELETE /ip-addresses/{id}`, `/reservations` | R / W |
| Conflicts | `GET /ipam/conflicts`, `GET /ipam/overlaps` | R |
| Topology | `GET /topology?site_id=&layer=l2|l3&min_confidence=` (graph DTO), `GET /links/{id}` (with evidence), `GET /neighbors`, `GET /mac-table?mac=`, `GET /routes`, `GET/POST /topology/snapshots`, `GET /topology/snapshots/{a}/diff/{b}` | R |

### Discovery

| Resource | Endpoints | Perm |
|---|---|---|
| Scan scopes | `GET/POST /scan-scopes`, `PATCH/DELETE /scan-scopes/{id}`, `POST /scan-scopes/{id}/approve` | `discovery.manage`; approve = `discovery.approve_scope` |
| Profiles | `GET/POST /discovery/profiles`, `PATCH/DELETE …/{id}` | `discovery.manage` |
| Jobs | `POST /discovery/jobs` (manual run; 202), `GET /discovery/jobs`, `GET/DELETE /discovery/jobs/{id}` (cancel) | `discovery.run` |
| Runs | `GET /discovery/runs?job_id=`, `GET /discovery/runs/{id}` | R |
| Observations | `GET /observations?subject=&kind=&since=` (debug/provenance view) | R |
| Changes | `GET /changes?entity_type=&entity_id=&since=` | R |

### Monitoring and security

| Resource | Endpoints | Perm |
|---|---|---|
| Checks / metric definitions | `GET/POST /monitoring/checks`, `GET /metrics?subject=` | R / W |
| Metric data | `GET /metrics/{id}/series?from=&to=&step=` (server picks raw/5m/1h) | R |
| Alert rules | `GET/POST /alert-rules`, `PATCH/DELETE …/{id}` | W |
| Alerts | `GET /alerts`, `POST /alerts/{id}/ack`, `POST /alerts/{id}/resolve` | R / `alerts.ack` |
| Findings | `GET /security/findings`, `PATCH /security/findings/{id}` (status) | R / W |
| Audit log | `GET /audit-log` (filters, export) | `audit.read` (no write endpoint exists) |

### Configuration and operations

| Resource | Endpoints | Perm |
|---|---|---|
| Config backups | `GET /config-backups?device_id=`, `GET /config-backups/{id}` (secrets masked unless `config.read_secrets`), `POST /devices/{id}/config-backups` (trigger, 202) | R / `config.backup` |
| Config diffs | `GET /config-backups/{a}/diff/{b}` | R |
| Operations | `POST /operations` (creates PROPOSED), `GET /operations`, `GET /operations/{id}`, `POST /operations/{id}/validate`, `POST /operations/{id}/submit`, `POST /operations/{id}/cancel` | `operations.propose` |
| Approvals | `POST /operations/{id}/approvals` `{decision: approve|reject, payload_hash, comment}` | `operations.approve`; requester ≠ approver unless the org policy allows self-approval (Edge single-user mode) |
| Execution | **No endpoint executes directly.** The executor picks up APPROVED operations; `GET /operations/{id}/executions` | R |
| Restore config | `POST /operations` with `kind=config_restore` (same lifecycle) | `operations.propose` |

### Collectors

| Resource | Endpoints | Perm |
|---|---|---|
| Admin | `GET/POST /collectors` (POST returns a one-time enrollment token), `GET/PATCH/DELETE /collectors/{id}` | `collectors.manage` |
| Collector protocol (separate auth, mTLS) | `POST /collector/v1/enroll`, `POST /collector/v1/heartbeat`, `POST /collector/v1/jobs/lease`, `POST /collector/v1/jobs/{id}/results` (observation batches, gzip), `POST /collector/v1/jobs/{id}/complete` | collector identity only; cannot call `/api/v1` |

## 4. Example: device resource (DTO, not the DB row)

```json
{
  "id": "0193c4d2-7a1e-7c3b-9a55-2f1d8e0c4b10",
  "site_id": "0193c4d2-0000-7000-8000-000000000001",
  "name": "nas",
  "display_name": null,
  "type": "nas",
  "kind": "physical",
  "status": "online",
  "manufacturer": "Synology",
  "os": { "family": "Linux", "name": "DSM 7", "confidence": 88, "source": "nmap" },
  "identifiers": [
    { "scheme": "mac", "value": "00:11:32:aa:bb:01", "strength": 50 }
  ],
  "primary_address": "192.168.1.20",
  "first_seen": "2026-11-02T18:04:11Z",
  "last_seen": "2026-12-12T21:55:02Z",
  "assertions": { "name": "observed", "type": "manual_verified" },
  "links": { "interfaces": "/api/v1/interfaces?device_id=0193c4d2-7a1e-7c3b-9a55-2f1d8e0c4b10" }
}
```

## 5. Example error

```json
{
  "type": "https://constellation.local/problems/scope-not-authorized",
  "title": "Cible hors du périmètre autorisé",
  "status": 422,
  "code": "scope_not_authorized",
  "detail": "10.20.0.5 n'appartient à aucun périmètre de scan approuvé du site « Siège ».",
  "errors": [{ "field": "targets[0]", "code": "out_of_scope", "message": "Hors périmètre" }]
}
```

(`type` URIs are identifiers, not fetched; no outbound call.)

## 6. Mapping legacy → v1

| Legacy | v1 equivalent |
|---|---|
| `GET /api/state` | `GET /api/v1/devices?include=interfaces,services` + `GET /api/v1/prefixes` + `GET /api/v1/discovery/jobs?limit=3` |
| `POST /api/scans {type:fast}` | `POST /api/v1/discovery/jobs {profile: "builtin-fast"}` |
| `POST /api/scans {type:deep, targets}` | `POST /api/v1/discovery/jobs {profile: "builtin-deep", targets}` (targets validated against scopes) |
| `GET/PUT /api/settings` | `/api/v1/discovery/profiles` (built-in profiles) + `/api/v1/scan-scopes` |
| `GET /api/logs` | `GET /api/v1/journal` (operational) and `GET /api/v1/audit-log` (security) |
| `GET /api/export` | `GET /api/v1/devices?format=csv` (streamed) |
| `GET /api/events` | `GET /api/v1/events` |


## 7. Service fingerprinting, plugins and integrations API additions

These candidate routes extend the /api/v1 catalogue; they are not implemented. All routes remain
subject to org/site scoping, pagination, rate limits, audit and permissions.

| Resource | Candidate endpoints | Permission intent |
|---|---|---|
| Fingerprint assessments | GET /fingerprint-assessments, GET /fingerprint-assessments/{id}, POST /fingerprint-assessments/{id}/verify, /reject | inventory.read / fingerprint.verify |
| Service evidence | GET /services/{id}/evidence | inventory.read; sensitive fields redacted |
| Plugin registry | GET /plugins, GET /plugins/{id}, GET /plugin-catalogue | plugins.read |
| Plugin lifecycle | POST /plugin-installations {plugin_id, version}, POST /plugin-installations/{id}/enable, /disable, /update {version}, DELETE /plugin-installations/{id} (catalogue revocation is read-only data) | plugins.install (instance) / plugins.enable; audited |
| Integration connections | GET/POST /integrations, GET/PATCH/DELETE /integrations/{id} | integrations.read / integrations.manage |
| Integration actions | POST /integrations/{id}/test, /sync, /disconnect (integrations.manage); POST /integrations/{id}/authorize (integrations.authorize, different user) | separation of duties |

Rules:
- A recommendation endpoint is read-only and cannot trigger installation.
- Installation, enablement, permission grant and connection authorization are distinct actions.
- Credential DTOs contain vault references and metadata only, never secret values.
- Endpoint configuration is validated against SSRF policy before connection testing and every sync.
- Mutations use Idempotency-Key where retries could duplicate work.
- Long-running install/sync operations return 202 with a job/resource Location.
- No plugin endpoint invokes infrastructure write capabilities directly; those remain in Operations.
- SSE events are scoped and contain identifiers/status, never secrets or raw untrusted payloads.
