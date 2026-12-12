# Deployment Architecture

> Status: **draft for CTO approval**. §1 describes what exists and works today.

## 1. Current deployment (verified)

| Item | State |
|---|---|
| Artifacts | GitHub release per `backend/Cargo.toml` version: `constellation-pi-arm64.tar.gz`, `constellation-linux-amd64.tar.gz`, `SHA256SUMS` (static musl binaries via `cargo zigbuild`) ✅ (v0.1.0 published) |
| Install | `deploy/pi/install.sh`: aarch64 check, apt `nmap iproute2`, binary to `/usr/local/bin`, env file `/etc/constellation.env` (0600, random password), data `/var/lib/constellation` (0700), systemd unit ✅ |
| Service | systemd, `User=root`, sandboxing (`ProtectSystem=strict`, `ProtectHome`, `NoNewPrivileges`, `ReadWritePaths`, `MemoryMax=256M`) ✅ |
| Update | `constellation-update`: compares `/api/health` version with GitHub `releases/latest`, verifies SHA-256, swaps binary, restarts ✅ |
| Docker image | 📄 `Dockerfile` / `docker-compose.yml` are placeholders |
| CI | `ci.yml` (frontend build, fmt, clippy, tests), `release.yml` (self-tagging release) ✅ |
| Measured footprint | 5.0 MB binary, 36 ms startup, 6.5 MB RSS idle (x86_64, demo); arm64 binary 4.8 MB, ran under qemu ✅. Not yet measured on real Pi hardware |

## 2. Profiles

All three profiles run **the same binary** (feature set may differ) with the same API.

```mermaid
flowchart TB
  subgraph Edge["Edge profile (Raspberry Pi)"]
    E1["constellation<br/>mode=server, db=sqlite<br/>local discovery + monitoring"]
    E2[(SQLite WAL)]
    E1 --- E2
  end
  subgraph Server["Server profile (Linux VM / host)"]
    S1["constellation<br/>mode=server, db=postgres"]
    S2[(PostgreSQL)]
    S3["reverse proxy (optional)<br/>or built-in TLS"]
    S3 --> S1 --- S2
  end
  subgraph Dist["Distributed profile"]
    C1["constellation mode=collector<br/>site A (Pi)"]
    C2["constellation mode=collector<br/>site B (VM)"]
    CENTRAL["central = Server profile"]
    C1 -- "mTLS outbound :443" --> CENTRAL
    C2 -- "mTLS outbound :443" --> CENTRAL
  end
```

| | Edge | Server | Distributed |
|---|---|---|---|
| Hardware | Pi 4/5 (2–8 GB), SD/SSD | 2+ vCPU, 4+ GB | central = Server; collectors = Edge-class |
| DB | SQLite | PostgreSQL ≥ 15 (SQLite allowed for small single-site) | central PostgreSQL; collectors keep a small SQLite **spool** only |
| Orgs/sites | 1 org, 1+ sites | many | many; collector ⇔ 1 site |
| Discovery | local | local + collectors | collectors (central may also scan locally) |
| Concurrency | low (default 64 probes, 1 nmap) | configurable | per collector |
| Install | tarball + systemd (today), Docker image (phase 2 deliverable) | Docker/compose, systemd, package | collector: tarball/systemd or container |
| TLS | optional (LAN), recommended | required | required (mTLS) |
| Backups | `constellation backup` → file (SQLite `VACUUM INTO`) | `pg_dump` + vault key escrow | central only |

### 2.1 Configuration

- `MODE=server|collector` (default `server`).
- `DATABASE_URL`: `sqlite:///var/lib/constellation/constellation.db` (default, derived from
  `DATA_DIR` for compatibility) or `postgres://…`.
- Existing environment variables stay valid. Those that become profile settings
  (`FASTSCAN_INTERVAL`…) seed the built-in profiles on first start, which is how they already
  seed `settings` today.
- Collector: `CENTRAL_URL`, `ENROLLMENT_TOKEN` (first start only), `SPOOL_MAX_MB`.

## 3. Collector lifecycle

```mermaid
sequenceDiagram
  participant Admin
  participant Central
  participant Col as Collector (site B)
  Admin->>Central: POST /api/v1/collectors {site: B}
  Central-->>Admin: one-time enrollment token (15 min)
  Admin->>Col: install + ENROLLMENT_TOKEN
  Col->>Col: generate key pair
  Col->>Central: POST /collector/v1/enroll {token, CSR}
  Central-->>Col: client cert + CA bundle + site config
  loop every 30 s
    Col->>Central: heartbeat {version, load, queue}
    Col->>Central: jobs/lease
    Central-->>Col: job (scope ⊆ site B, encrypted creds)
    Col->>Col: run adapters, spool observations
    Col->>Central: results (gzip batches, idempotent seq)
  end
  Note over Col,Central: Central unreachable → collector keeps running scheduled jobs from<br/>its last config, spools up to SPOOL_MAX_MB, replays in order on reconnect
```

- **Results are idempotent:** each batch carries `(collector_id, job_id, seq)`, and the central
  instance ignores duplicates.
- **Version skew:** the central instance accepts collectors one minor version behind. The
  heartbeat reports the version and the UI flags outdated collectors. Collector auto-update reuses
  the `constellation-update` mechanism (SHA-256 verified), pinned to the central version.
- **Health:** a missed heartbeat for more than 3 × the interval marks the collector `stale` and
  raises an alert. Jobs leased by a dead collector return to the queue after the lease expires.

## 4. Upgrades and migrations

- Startup runs migrations in a transaction (as today) **after** an automatic backup when the
  schema version changes (new; see DATABASE_DESIGN §4).
- Updates stay operator-triggered (`constellation-update`), with no silent auto-update. Server
  profile: container image tags and compose.
- Rollback: previous binary kept as `/usr/local/bin/constellation.prev` (new, small change to
  `update.sh`) plus the DB backup file.

## 5. Observability of the platform itself

- Structured logs (`LOG_FORMAT=json` option), request IDs.
- `GET /api/v1/system/health` (liveness/readiness, DB, scheduler, collectors) and
  `GET /metrics` in Prometheus text format (opt-in, auth required) for Server deployments.
- Self-metrics recorded in the monitoring module: job durations, queue depth, DB size, RSS.

## 6. Footprint gates (CI)

| Gate | Edge limit | Current |
|---|---|---|
| Binary (Edge features, arm64 musl) | < 15 MB | 4.8 MB |
| Container image | < 60 MB | n/a (placeholder) |
| Idle RSS (demo dataset, ~30 devices today; 200-device synthetic set to add) | < 30 MB | 6.5 MB |
| Startup to ready | < 1 s | 36 ms |

These are measured in CI on x86_64 and manually on a Pi 5 at each phase end (the report includes
both).


## 7. Plugin deployment and catalogue connectivity

- Built-in adapters ship in normal Edge and Server binaries and work without catalogue access.
- External plugin execution is optional. It is disabled by default on Edge until process isolation,
  memory/CPU overhead, startup impact and upgrade/rollback are measured on Pi 4/5.
- External artifacts are stored in a dedicated service-owned plugin directory, not loaded from
  arbitrary user-writable paths. Verify digest and signature before install, enable and update.
- Plugin processes run under a restricted identity with explicit filesystem/network permissions,
  resource limits and a typed RPC channel to the host.
- Catalogue synchronization is optional, outbound-only and configurable. Outage does not block
  startup, built-in discovery or installed integrations.
- Plugin versions are pinned. Updates are operator-triggered, verified and rollback-capable; no
  silent auto-update.
- Backups include plugin configuration and metadata but not master keys or plaintext credentials.
  Document whether artifacts are re-fetched by digest or included in an operator-selected policy.
- Edge footprint gates remain binding. External runtime and catalogue costs must be measured
  separately before enabling them by default.
- External plugins run on the central instance only; collectors and the container image do not
  run them until a dedicated ADR (see ADR-021).
