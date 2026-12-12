# Security Architecture

> Status: **draft for CTO approval**. §1 is an assessment of the code at `9b38ae5`; everything
> after it is target design.

## 1. Current security assessment (verified)

### 1.1 Strengths

| Control | Evidence |
|---|---|
| No shell for subprocesses | `tokio::process::Command` with argv arrays (`scan/nmap.rs`, `scan/netinfo.rs`) |
| Input validation for scan targets | CIDRs/IPs parsed with `ipnet`/`std::net`; deep targets limited to 1–256 IPv4; settings accept /16–/32 |
| nmap argument allow-list | `DEEPSCAN_ARGS` rejects `-o*`, `-i*`, `--resume`, `--stylesheet`, `--datadir`, `--servicedb`, `--versiondb`, `--excludefile`, `--script*` (unit-tested) |
| Password storage | Argon2 PHC hash supported (`AUTH_PASSWORD_HASH`); plaintext env compare is constant time (`subtle`) |
| Token integrity | HMAC-SHA256 with a 32-byte secret, constant-time verify, expiry (`AUTH_TTL_SECONDS`) |
| Secret file | `DATA_DIR/.secret` created with mode 0600 |
| Brute force | 5 failures/min per IP → 60 s block + 500 ms delay per failure; logged |
| No outbound calls | Fonts self-hosted, no CDN, no telemetry |
| Deployment hardening | systemd `ProtectSystem=strict`, `ProtectHome`, `NoNewPrivileges`, `ReadWritePaths` limited, `MemoryMax=256M`; installer generates a random password; env file mode 0600 |
| Release integrity | `SHA256SUMS` published and verified by `constellation-update` |
| Error hygiene | Internal errors logged, generic message returned |

### 1.2 Weaknesses and risks (to address, ordered by severity)

| # | Finding | Risk | Recommendation | Phase |
|---|---|---|---|---|
| S1 | **Authentication is optional**: with no `AUTH_PASSWORD`, the whole API (including scan triggering) is open; only a UI banner warns | Inventory disclosure and scan abuse on a shared LAN | Target: auth always on; first-run setup wizard creates the admin. Keep an explicit `AUTH_DISABLED=true` for demo only | 1 |
| S2 | **Stateless tokens cannot be revoked**: logout only deletes the token client-side; a stolen token is valid until expiry (24 h) | Session hijack persists | Server-side `session` table (hashed opaque tokens), revocation, idle timeout | 1 |
| S3 | **Token in `localStorage`** and **`?token=` on SSE** | XSS → token theft; token in proxy/access logs | HttpOnly `Secure` `SameSite=Strict` session cookie for the UI + CSRF protection on unsafe methods; short-lived single-use SSE ticket; bearer tokens only for API clients | 1 |
| S4 | **No security headers** (CSP, `X-Content-Type-Options`, `frame-ancestors`, `Referrer-Policy`) | Clickjacking; weaker XSS defence | Strict CSP `default-src 'self'` (no inline script; Vite build already compatible), `nosniff`, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer` | 1 |
| S5 | **No TLS** | Credentials in clear on the LAN | Optional built-in TLS (ADR-012) + documented reverse proxy; `Secure` cookies when TLS | 1 |
| S6 | **Service runs as root** (needed for SYN scan, OS detection, ARP) | Any RCE = root on the Pi | Run as a dedicated `constellation` user with `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN` and `nmap --privileged`; verify that nmap honours capabilities on the Pi target (to be tested; fallback is the current root mode) | 1 |
| S7 | Rate limiter keyed on the TCP peer IP | Behind a reverse proxy, every user shares one IP (lock-out of everyone) | `TRUSTED_PROXIES` setting; honour `X-Forwarded-For` only from those | 1 |
| S8 | **No authorization model**: one user = full admin | Cannot delegate | RBAC (§3) | 1–3 |
| S9 | **Scanning scope is implicit**: auto-detected subnets are scanned without an explicit approval; manual targets only need to be IPv4 | Scanning a network the user does not own (e.g. guest/corporate VLAN reachable from the Pi) | Approved `scan_scope` required (§5); auto-detected scopes are *proposed* on Server profile | 2 |
| S10 | Journal is deletable/rotating and mixes operational and security events | No forensic trail | Separate append-only, hash-chained audit log | 1 |
| S11 | Auth secret derived file and DB are both in `DATA_DIR`, no encryption at rest | Disk theft reveals inventory (acceptable for v0, not for credentials) | Vault with key outside the DB (§4); document full-disk encryption for Server | 1 (vault) |
| S12 | Dependency auditing not automated | Vulnerable crates/npm packages | `cargo audit`/`cargo deny` and `npm audit --omit=dev` in CI | 1 |

## 2. Threat model (STRIDE summary)

```mermaid
flowchart LR
  subgraph Trusted["Trust boundary: Constellation host"]
    S[Server process]
    V[(Vault key)]
    DB[(Database)]
  end
  U[Browser user] -- "HTTPS (TLS) / session cookie" --> S
  T[API client] -- "HTTPS / API token" --> S
  C[Remote collector] -- "mTLS, outbound only" --> S
  S -- "SNMP / SSH / APIs with stored credentials" --> N[Network devices]
  S -- "probes within approved scopes" --> L[LAN hosts]
  A[Attacker on LAN] -. spoofed devices, ARP poisoning, malicious banners .-> S
```

| Threat | Example | Mitigations |
|---|---|---|
| **S**poofing | Fake collector; stolen session | mTLS with per-collector cert; hashed revocable sessions; MFA (P2) |
| **T**ampering | Malicious device returns crafted SNMP/LLDP/HTTP banner to poison inventory or inject into UI | All protocol parsers are strict and size-limited; values stored as data, rendered with `textContent` (current UI already avoids `innerHTML` for data, to keep); confidence model prevents a single weak observation from rewriting identity |
| **R**epudiation | "I never approved that change" | Hash-chained audit log, approval bound to payload hash, actor on every event |
| **I**nformation disclosure | Credentials in logs/API; config backups containing secrets | Vault; redaction layer on `tracing` fields; secrets masked in configs; 404 for out-of-scope objects |
| **D**enial of service | Huge scan scope, slow-loris, oversized collector uploads | Scope size limits per profile, global probe concurrency, request body limits (already: axum defaults + timeout layer), upload quotas per collector |
| **E**levation of privilege | Operator approves own change; injection into device CLI | Separation of duties; operations are typed templates with validated parameters, never free-form CLI strings |

## 3. Identity and access (RBAC)

- **Principals:** users (human), API tokens (machine, owned by a user, scoped subset of the
  user's permissions), collectors (separate protocol, no RBAC permissions).
- **Permission catalogue** (stable codes): `inventory.read`, `inventory.write`, `ipam.read`,
  `ipam.write`, `topology.read`, `discovery.run`, `discovery.manage`, `discovery.approve_scope`,
  `monitoring.read`, `monitoring.manage`, `alerts.ack`, `config.read`, `config.read_secrets`,
  `config.backup`, `operations.propose`, `operations.approve`, `credentials.manage`,
  `audit.read`, `users.manage`, `collectors.manage`, `settings.manage`, `fingerprint.verify`, `plugins.read`, `plugins.install` (instance-level, superadmin), `plugins.enable`, `integrations.read`, `integrations.manage`, `integrations.authorize` (cannot authorize a connection one configured, same rule as `operations.approve`).
- **Built-in roles:** `viewer`, `operator` (read + run discovery + ack alerts + propose),
  `network_admin` (+ manage + approve), `security_auditor` (read + audit), `org_admin` (all in org).
  Instance-level `superadmin` for multi-org deployments.
- **Scope:** a role assignment is either org-wide or limited to one site (`user_role.site_id`).
  Authorization = permission ∈ roles(user, scope of target object).
- **Enforcement points:**
  1. an axum extractor checks the permission;
  2. repositories filter by `Scope` (org and allowed sites), so a forgotten check still cannot
     leak another org;
  3. tests cover a role × endpoint × scope matrix.
- **Separation of duties:** `operations.approve` cannot approve an operation requested by the same
  user, unless the org policy `allow_self_approval=true`. That policy is the default **only** in
  the Edge single-admin setup, and every self-approval is flagged in the audit log.

## 4. Secrets and credentials

```mermaid
flowchart LR
  MK["Master key (32 B)<br/>file 0400 outside DB<br/>or env / systemd credential"] -->|wraps| DEK["Data encryption key per org<br/>(stored wrapped in DB)"]
  DEK -->|"XChaCha20-Poly1305<br/>AAD = org_id, credential_id, kind"| CT[(credential.ciphertext)]
  CT -->|decrypt in memory<br/>only inside adapter call| AD[Adapter]
  AD -. zeroize after use .-> X[ ]
```

- Envelope encryption (💡 ADR-011). Master key from `CREDENTIALS_KEY_FILE` (default
  `/etc/constellation/master.key`, created by the installer, 0400, owned by the service user) or
  from a systemd `LoadCredential=`.
- Key rotation: re-wrap DEKs; `key_version` on each ciphertext.
- Read repositories return `CredentialReference` only. Decryption happens in an
  `SecretStore::with_secret(id, |s| …)` closure, and secrets are held in a zeroizing type with
  redacted `Debug`.
- SSH keys: stored encrypted; host keys pinned on first use (TOFU) and changes raise a finding
  and block operations.
- SNMP: v3 (authPriv) recommended; v2c communities flagged as a `weak_snmp` finding.
- Backups (`constellation backup`) never include the master key. Restoring requires it.

## 5. Network scope authorization (no unauthorized scanning)

- Every probe target must be inside an **approved `scan_scope`** of the job's site, minus its
  exclusions. This check runs **in the discovery engine**, not in the API, so no caller (API,
  scheduler, collector, workflow) can bypass it.
- Scope approval requires `discovery.approve_scope`. Changes to a scope reset its approval.
- Edge profile: on first start, auto-detected local subnets are created as scopes and
  **auto-approved by the setup wizard step**, with an explicit confirmation shown to the admin.
  This keeps today's zero-configuration experience while making the decision explicit and
  audited.
- Hard limits:
  - maximum size per scope (default /16 IPv4; IPv6 sweeps only for prefixes /120 and smaller);
    larger IPv6 prefixes rely on passive sources such as the ND cache, DHCPv6 and SNMP;
  - maximum probes per second;
  - optional maintenance windows.
- **SSRF:** integration endpoints (Proxmox URL, vendor APIs, webhooks) are validated:
  - scheme allow-list (`https`, `http` only if explicitly allowed);
  - DNS resolution checked against an allow-list of private ranges or the approved scopes;
  - link-local, loopback and metadata addresses (169.254.169.254, fd00:ec2::254) are blocked
    unless explicitly allowed;
  - redirects are not followed across hosts.

## 6. Operations safety (no unauthorized changes)

- Adapter traits separate `Read` from `Write` capabilities. Only the Operations executor holds
  write handles (architecture test).
- Operations are **typed** (`SetInterfaceAdminStatus{iface, up}`, `SetAccessVlan{iface, vid}`,
  `SetPoe{iface, enabled}`, `ApplyTemplate{template_id, params}`), not CLI strings. Each adapter
  renders vendor commands from the typed payload with escaping and parameter validation.
- "Approved command templates": an admin-defined template with typed parameters (regex/enum/
  range constrained). Free-form commands are **not supported**.
- Blast-radius guard: an operation is refused if it would disable the interface through which
  Constellation (or the collector) reaches the device, unless the operation explicitly declares an
  out-of-band path. Detection uses the topology plus the management address.
- Execution window and expiry; re-validation of the before state at execution time.

## 7. Audit

- Append-only `audit_log`, hash-chained: `hash = SHA-256(prev_hash || canonical_json(row))`.
- Events: logins (success/failure), session/token creation and revocation, user/role changes,
  credential create/update/use (use = adapter + device, never the secret), scope approval,
  discovery job requests, every operation transition, config backup access with secrets,
  settings changes, collector enrollment.
- Exportable (JSON lines). The verification command `constellation audit verify` recomputes the
  chain.

## 8. Collector security

- Enrollment: admin creates a collector, gets a **single-use token** (15 min TTL). The collector
  generates its key pair locally and sends a CSR with the token. The central instance signs a
  client certificate with an internal CA (key in the vault).
- Transport: TLS 1.3, mutual authentication; the collector pins the central CA. Connections are
  **outbound only from the collector**: no inbound port at remote sites.
- Authorization: a collector can lease only jobs of its own site's scopes and post observations
  tagged with its site. The server rejects observations outside those scopes.
- Credentials sent to collectors: per job, encrypted to the collector's public key, kept in
  memory only, and never persisted on the collector unless the site policy allows offline
  operation.
- Revocation: disabling a collector revokes its certificate serial (checked on every request).

## 9. Secure development rules (additions to CLAUDE.md §Rules)

- Every new protocol parser gets fixture tests and a size limit. Fuzzing is recommended for
  binary protocols (SNMP BER, LLDP TLV).
- No `format!` into shell or device CLI without the adapter's escaping helper; a lint test greps
  for `Command::new("sh")`/`bash`.
- `cargo deny` (licenses, advisories, duplicate versions) in CI.
- Secrets never implement `Display`. `Debug` prints `***`.
- Security-relevant changes require a test in `tests/security_*.rs`.


## 10. Plugin and integration security extensions

The plugin and integration design inherits the existing STRIDE model, RBAC, vault, SSRF controls,
scan-scope authorization, audit and Operations boundary.

### 10.1 Trust is not permission

- Catalogue publication is not a security review and does not authorize execution.
- Verification, installation, enablement, configuration, connection and capability grant are
  separate states and actions.
- A signature proves artifact provenance/integrity against a trusted key; it does not prove that
  the plugin is harmless.
- Community plugins are untrusted by default. Revocation and disablement must work locally while
  the catalogue is unavailable.

### 10.2 External plugin isolation

- Community plugins execute out of process through a versioned typed RPC contract.
- Do not load arbitrary native libraries into the Constellation process.
- Plugin processes receive no database credentials, master key, unrestricted filesystem access or
  ambient host privileges.
- Enforce per-plugin CPU, memory, wall-clock, output-size and concurrency quotas.
- Host mediates every network destination and capability request; deny by default.
- Plugin output is untrusted input and passes schema validation, size limits and provenance tagging.
- A plugin cannot execute arbitrary shell, Nmap NSE scripts or free-form device commands.

### 10.3 Integration endpoint protections

- Validate scheme, DNS answers and resolved IP addresses at connection time and every reconnect.
- Block loopback, link-local and cloud metadata destinations unless a narrowly scoped policy allows.
- Revalidate redirects; default to no cross-host redirects.
- Require TLS certificate verification by default. Do not offer a global insecure-TLS switch.
- Bind credentials to the intended integration and org/site scope; never pass them to arbitrary
  plugin code or redirect targets.
- Rate-limit sync and cap response/body sizes.

### 10.4 Audit and incident response

Audit catalogue source changes, signature failures, plugin installation/enablement/update,
permission grants/revocations, integration connection tests, credential use, sync failures and
plugin crashes. Logs contain identifiers and reason codes, not secrets or raw credentials. Provide
a local disable/revoke action that works while the catalogue is offline.
