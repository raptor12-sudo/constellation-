# DECISIONS.md

Log of structural choices and deviations from `SPEC.md`. Newest at the bottom of each section.

## Phase 0 — Scaffolding (2026-12-12)

### Toolchain found in the dev environment
- Rust 1.97.0 (stable), Cargo 1.97.0. Node 22.23.5, npm 10.9.9.

### Versions locked (checked on crates.io / npm on 2026-12-12)
| Crate / package | SPEC | Locked | Note |
|---|---|---|---|
| tokio | 1.54 | 1.54.2 | + `io-util` feature (reading nmap stdout) |
| axum | 0.8 | 0.8.9 | `default-features = false`, only `http1, json, query, tokio, matched-path, original-uri, tracing` |
| tower-http | 0.7 | 0.7.1 | `compression-gzip, compression-br, trace, cors, timeout` |
| bollard | 0.22 | 0.22.0 | `default-features = false, features = ["http","pipe"]` → no TLS stack (unix socket + plain TCP for docker-socket-proxy) |
| rusqlite | 0.44 | 0.44.0 | `bundled` |
| quick-xml | 0.42 | 0.42.0 | |
| rust-embed | 8 | 8.14.0 | `mime-guess` feature for Content-Type |
| ipnet | 2.12 | 2.12.3 | `serde` feature |
| hmac / sha2 | latest | **0.13.0 / 0.11.3** | New `digest 0.11` generation — API differs slightly from older tutorials (check docs.rs when implementing `auth.rs`). |
| base64 | latest | **0.23.1** | |
| rand | latest | **0.10.5** | rand 0.10 API (`rand::rng()`, `RngExt`…) — verify on docs.rs |
| argon2 | 0.6 | 0.6.0 | |
| thiserror / anyhow | latest | 2.0.21 / 1.0.105 | |
| + tower | — | 0.5.3 | needed for `ServiceExt::oneshot` in HTTP tests (dev-dep `util`) |
| + futures-util, tokio-stream | — | 0.3.34 / 0.1.19 | SSE stream from `broadcast::Receiver` |
| vite | 8 | 8.4.2 | Rolldown-based |
| typescript | latest | **7.0.2** | native compiler; `tsc --noEmit` works as before |
| cytoscape | 3.35 | 3.35.1 | ships its own `index.d.ts` |
| cytoscape-fcose | 2.2 | 2.2.0 | **No `@types/cytoscape-fcose`**: it pins an old `@types/cytoscape` that conflicts with the bundled types; a 6-line local declaration lives in `frontend/src/types/`. |
| lucide | 1.x | 1.91.0 | `IconNode = [tag, attrs][]` — converted to SVG data-URI in `graph/icons.ts` |
| @fontsource-variable/inter / @fontsource/jetbrains-mono | 5.x | 5.3.2 / 5.3.1 | |

### Structure
- **Test fixtures** live in `backend/tests/fixtures/` (Cargo's conventional location, shared by
  unit tests via `include_str!` and by HTTP integration tests in `backend/tests/`), rather than
  `backend/src/tests/fixtures/`.
- `rust-embed` uses `#[allow_missing = true]` so the backend compiles (`cargo check`, `cargo test`)
  without a prior frontend build; the binary then answers "frontend not built" on `/`.
  The Docker build always builds the frontend first.
- Release profile also sets `panic = "abort"` (smaller binary, no unwinding needed).
  `opt-level` "z" vs "3" will be measured in phase 5.

### Open points for later phases
- Font subsets: fontsource ships cyrillic/greek/vietnamese subsets; we will import only
  `latin` + `latin-ext` in phase 3 to cut ~100 kB from the embedded assets.
- JS bundle is 566 kB raw / 173 kB gzip, almost all Cytoscape — acceptable (served compressed,
  embedded once). Vite's 500 kB warning will be silenced via `chunkSizeWarningLimit` in phase 3.

## Phase 2 — Backend core (2026-12-12)

### Test fixtures (real captures)
- No physical LAN in the dev container: I built a **lab LAN out of Linux network namespaces**
  (bridge `brlab` 10.10.20.0/24, veth pairs, real OUIs: Synology, Raspberry Pi, Espressif, Brother)
  with real services (OpenSSH, HTTP, raw TCP 515/9100). The 3 nmap captures were produced
  by nmap 7.94 against it, plus `192.0.2.0/24` (the container's network, RFC 5737 range):
  - `nmap_sn_lan.xml`: `-sn` in root (ARP, MAC + vendor);
  - `nmap_deep_root.xml`: `-sS -sV -O --osscan-guess --top-ports 200`;
  - `nmap_deep_nonroot.xml`: `-sT -sV` run as `nobody` (neither MAC nor OS).
  The addresses are already anonymous (lab or documentation ranges). No reverse DNS in the lab:
  `hostname` is covered by an inline XML test.
- `ip_addr.json` / `ip_route_default.json`: real `ip -j` output, with a `docker0` (excluded)
  and a `/16` interface (reduced to /24) added to test the filtering rules.
- `ip -j addr show` **without `-4`**: `-4` drops the `address` field (the MAC), which `self` needs.
  IPv4 filtering is done on our side.

### Architecture
- **lib + bin**: `src/lib.rs` exposes the modules and `build_state()`, so `tests/api.rs`
  tests the real router (`tower::ServiceExt::oneshot`).
- **SQLite**: a single connection behind a `std::sync::Mutex`, always used inside
  `spawn_blocking`. No pool: the write volume is tiny and this saves RAM.
- **Demo data in a separate file** (`constellation-demo.db`): never mixed with a real inventory.
- Logs are trimmed every 100 inserts (≤ 5 100 lines at worst), scans on every insert (500).
- quick-xml 0.42: `QName` is now `&str` and `unescape_value` is deprecated in favour of
  `normalized_value(XmlVersion)`. Elements inside `<hosthint>` are skipped
  (otherwise they create phantom hosts).

### API: additions and clarifications
- `POST /api/settings/reset` (the "Réinitialiser aux valeurs d'environnement" button);
  `GET /api/settings` also returns `detected_subnets` and `env_defaults`.
- Intervals are in **seconds** in the API (the UI shows minutes). Non-zero minimum: 30 s,
  maximum 7 days. `deep_top_ports`: 1–1000. CIDRs are stored canonicalized and deduplicated.
- `GET /api/logs?level=warn` = **minimum** level (warn + error).
- `type: all` creates **3 rows** (fast, docker, deep), runs them in sequence and returns the id
  of the first. 409 if any of the three types is already running.
- Scan statuses: `running | done | error | skipped | interrupted` (`interrupted` is set at
  startup/shutdown for scans left running).
- SSE: the first event is always `state {version}` (lets a reconnected client decide whether
  to reload). If a client falls behind (lag), it receives `state`. `scan` events carry
  `progress: [done, total]` during a deep scan.
- `/api/events` is excluded from the 30 s timeout; compression skips `text/event-stream`
  (tower-http's default predicate).
- The query-string token is accepted **only** on `/api/events` (401 elsewhere).
- Login rate limiting uses the TCP IP (`ConnectInfo`); `X-Forwarded-For` is deliberately
  ignored (spoofable). Behind a reverse proxy all clients share one bucket: documented in phase 5.
- `/api/*` routes not found return a JSON 404 (no SPA fallback).
- `DELETE /api/devices/self` is refused (400).

### Ingest rules: decisions not specified in SPEC §4
- **MAC-less sighting** of an IP already held by a known device on the same network
  (e.g. a non-root scan after a root scan): it updates that device instead of creating an
  `ip:` duplicate.
- **Deep scan**: it only enriches known devices (an unknown IP is ignored and counted). Ports are
  **merged across the batches of the same run** (a device with several IPs is not overwritten
  by its last batch). The run's summary is read back from the database. For a container,
  nmap's OS never replaces the image's OS (`linux/arm64`).
- **Subnet removed from the settings**: its network is deleted on the next fast scan (cascade),
  then the hosts left without interfaces are deleted.
- **Rule 6 in both directions**: the Docker scan also removes the host interfaces that nmap
  had created for a container IP or MAC (when fast runs before docker).
- **Stopped container**: we keep its interfaces with `ip = NULL` and `status = offline`, so the
  map still knows which networks it belongs to.
- `docker:none` is ignored. `docker:host` is created when a container uses `network_mode=host`.
- **Display name**: short hostname (before the first `.`), otherwise the main IP. `self`: full hostname.
- **Category**: `self` → `server`. Containers have no category (the frontend relies on `kind`).
  There is no `switch` category in the spec: an Omada/TP-Link switch falls under `ap` via its OUI.
- `last_seen` of an offline interface = the last time it was seen online (basis for the `STALE_DAYS` purge).

### Scans
- **Non-root detection**: effective UID read from `/proc/self/status` (avoids a `libc` dependency).
- **`DEEPSCAN_ARGS`**: options that read or write files are refused at startup
  (`-o*`, `-i*`, `--script*`, `--resume`, `--datadir`, `--excludefile`, …). `-oX -` and the
  targets are always appended by the binary.
- **Docker in phase 2**: stub that reports "unavailable" → scan status `skipped`, a single `warn`
  in the journal; the scheduler then retries only every ≥ 10 min. Bollard arrives in phase 4.
- A scan's type is freed **as soon as its row is finalized** (fixed race: a client that saw
  `done` could get a 409 right afterwards).
- **Demo**: simulated scans last 1.2 s (to make the progress bar visible); deep scan at startup
  after **10 s** instead of 60 s. Deterministic PRNG (xorshift) so the tests can pin a seed.
- `tower-http`: `cors` feature removed. In dev, Vite's proxy makes CORS unnecessary.

### Measured
- Debug build, real nmap on the lab LAN: RSS **15 MB** after fast + deep scans.
  To be re-measured in release/musl in phase 5.
- SIGTERM: graceful shutdown, nmap killed (`kill_on_drop`), WAL checkpoint → only the
  `.db` file remains.

## Phase 3 — Frontend (2026-12-12)

### Visual direction: NetBird-inspired, replaces the OpenPencil mockups
- **User decision** ("le même design que NetBird"): phase 1 (OpenPencil mockups, SPEC §10) is
  skipped. The visual language comes from the NetBird dashboard instead: dark
  graphite background (`#181A1D`), a left sidebar, a page header with title and description, compact
  tables, flat cards with a thin border, orange accent `#F68330`, cyan `#31E4F5`.
- The NetBird dashboard is **AGPL-3.0**: we copied **no code, logo, name or assets**. Only
  the general aesthetic (palette, layout) was used as inspiration. All CSS and the logo
  (three linked stars) are original.
- `design/tokens.json` (W3C DTCG format) is now **hand-written** and stays the single source:
  `frontend/scripts/gen-tokens.mjs` generates `src/styles/tokens.css` on every `dev`/`build`.
  The light theme is already defined (same keys, checked by the script); the toggle comes in phase 6.
- Deviations from SPEC §9 because of this choice:
  - the §9 palette is replaced by its NetBird equivalents: subnet = orange, Docker = cyan,
    self = green, gateway = yellow, containers violet → fuchsia;
  - **no frosted glass**: panels are opaque (`bg-raised` + border), as in NetBird. This is
    also lighter on a Raspberry Pi;
  - background `#16181B`; the two diffuse radial glows are kept (orange and cyan, ~7 %).
- Everything else in §9 is kept: node shapes, radial gradients, Lucide icons, halos
  (`underlay`), dashed offline rendering, trunk edges self → Docker networks, IP shown on the
  edge when hovered or selected, flow animation (skipped under `prefers-reduced-motion`), new-node
  pulse, fcose layout with positions stored in `localStorage`, legend, mini-stats, dot grid
  that follows the viewport.

### Structure
- Desktop (≥ 1100 px): sidebar with Carte / Tableau / Journal / Réglages. 768–1100 px: icon-only
  sidebar. < 768 px: compact header, bottom tab bar, bottom sheet for details, full-screen
  journal and settings.
- The SPEC §8 header (logo, pills, Scanner) is split between the sidebar (logo, nav,
  logout) and the page header (title, pills, Scanner button). The **[Carte | Tableau]**
  toggle in the toolbar is replaced by the sidebar navigation.
- The journal is a collapsible, resizable dock under the map and table, and a full page under
  `#/logs`. Hash routes: `#/map`, `#/table`, `#/logs`, `#/settings` (modal on desktop).
- Clicking a table row opens the map, selects the device and centers it.
- The auth-disabled warning is a banner that can be dismissed per session.
- **Cytoscape + fcose load lazily** (separate chunk of ~177 kB gzip). The main chunk is
  ~19 kB gzip. Fonts: our own `@font-face` with latin + latin-ext only.
- Hub labels: Cytoscape allows only one font per label, so the CIDR sits on a second line in
  Inter (not JetBrains Mono).
- "+N hors ligne" grouping (> 40 leaves) postponed to phase 6, as planned.

## Raspberry Pi deployment ahead of phase 5 (2026-12-12)
- At the user's request ("le lancer sur mon raspberry pi"), there is a native install with no
  Docker image: a static binary `aarch64-unknown-linux-musl` (cross-compiled with
  `cargo-zigbuild`, 4.8 MB, frontend embedded), plus `deploy/pi/install.sh` and a systemd unit.
- The service runs as **root** because nmap needs it for ARP discovery, SYN scans and OS
  detection. It is limited by the systemd sandbox (`ProtectSystem=strict`, `ProtectHome`,
  `NoNewPrivileges`, writes only to `/var/lib/constellation`, `MemoryMax=256M`).
- Auth is **on by default**: `install.sh` generates a random password in
  `/etc/constellation.env` (0600) and prints it once.
- The Docker scanner is still a stub (phase 4): the Docker scan shows as "ignoré".
- The phase 5 Docker image (multi-arch, compose) stays planned.

## Redesign: light and minimal (2026-12-12)
- **User decision**: rework the design in a "clair et minimal" direction (Linear / Vercel
  style), covering the map, layout, colours and mobile. **Replaces** the NetBird-inspired
  direction. Deviation from SPEC §9: **light theme by default**, dark theme available through a
  toggle in the top bar (pulled forward from phase 6), saved in `localStorage`.
- Palette: neutral greys, buttons in "ink" (black in light, white in dark), a single
  accent **indigo `#5B5BD6`** (focus, selection, progress). Status and category hues stay saturated
  but are used only for rings and icons.
- Layout: the sidebar is replaced by a **top bar** (logo, Carte / Tableau / Journal tabs,
  status, theme, settings, Scanner). A slim toolbar holds search, type, a **Filtres** popover
  (offline, network) and the summary. The map takes the full width; **details open as a floating
  card** (centering accounts for the space it covers); the journal is **collapsed by default**
  into a one-line bar showing the latest message.
- Map: light discs with a coloured ring and a **coloured** Lucide icon (no more gradients or glows),
  hubs lightly tinted, straight thin grey edges that take the device colour when
  highlighted, accent ring on selection. Radial gradients, the frosted glass and the dark
  default from §9 are dropped on purpose. Halo, flow, pulse, dashed offline nodes and the grid
  following the viewport are kept.
- `tokens.json`: `color.light` is the default (`:root`), `color.dark` sits under `[data-theme='dark']`.
  Shadows move into the themes. The `parseColor` parser accepts short `#fff` (minified CSS).

## Containers grouped by Compose project (2026-12-12)

Asked: "les conteneurs du même service devraient être regroupés en un". The user chose
**the Compose project** (`com.docker.compose.project`) as the grouping key, expandable on demand.

- Display only: the database and the API keep one device per container (own IP, ports, analysis).
  Grouping is computed in the frontend (`util/groups.ts`).
- A project with **2 or more** containers becomes one node `g:group:<project>` ("monitoring ·
  3/3 conteneurs", double ring). A single-container project or a standalone container stays a plain node.
- **Expand**: double-click the node, the button in its card, or the chevron in the table. The
  containers then sit inside a dashed box (Cytoscape compound node). The expanded set is kept in
  `localStorage` (`constellation.expanded.v1`) and shared between the map and the table.
- A collapsed group carries its members' links (union of networks; a link is solid while one
  member on it is up). Selecting a member from the table selects its group if it is collapsed.
- The group card shows the status (all / some / none running, error if one is unhealthy),
  networks, published ports, images, merged risks (with a count), and the containers, each
  clickable (this expands the group).
- Demo: containers are spread across projects `monitoring`, `reseau`, `domotique` and `omada`;
  portainer is standalone.

## Automatic update, Omada connector, topology view (2026-12-13)

Asked: "intègre un système de mise à jour automatique, et la carte : inspire-toi du dashboard
Omada, utilise ses méthodes de scan, adapte-les et améliore-les". Answers: update **automatically
every night**; Omada: **combine the three cases** (software controller, OC200/OC300, no controller).

- **Update**: systemd timer `constellation-update.timer` (03:30 ± 45 min, `Persistent=true`) runs
  `constellation-update --auto`. `AUTO_UPDATE=false` turns it off. The updater keeps
  `/usr/local/bin/constellation.previous` and restores it if `/api/health` does not report the
  new version within 30 s. Installs that predate it get the timer on their next update (the
  updater writes the units if missing). This is the one outbound call, made by a separate script,
  not by the binary; the "no outbound call at runtime" rule still holds for the program.
- **Omada API**: the official Open API documentation could not be reached from the build
  environment. The connector uses the controller's web API as implemented by the open-source
  `tplink-omada-api` client (used by Home Assistant): `/api/info`, `/{id}/api/v2/login`,
  `users/current`, `sites/{key}/devices`, `sites/{key}/topology`, `sites/{key}/clients`
  (`/openapi/v2/.../clients` from 6.2). It needs a read-only **Viewer** account
  (`OMADA_USERNAME`/`OMADA_PASSWORD`) rather than Open API client credentials. It works the same
  for the software controller (5.1+) and OC200/OC300. **Not tested against a real controller.**
- HTTP client: `reqwest` 0.13 without default features, rustls with the **ring** provider (aws-lc-rs
  does not cross-compile easily to static musl). arm64 binary: 5.0 → 6.6 MB.
- The controller is read on each fast scan. Its records go into `FastResult.l2` and are stored in
  `meta.l2` of the host with the same MAC. Omada equipment is classified `router`, `switch` (new
  category) or `ap`. Clients the controller knows but that ignored the ping sweep are added. A
  controller error is logged once per change and never fails the scan.
- **Topology view** (Omada-inspired, map button): breadthfirst tree rooted at an "Internet" node →
  gateway → subnets; a device with `meta.l2` hangs from its uplink (switch port or AP) with the
  port, or SSID and signal, written on the link; right-angle (taxi) links, dotted for Wi-Fi.
  Without a controller the tree is Internet → gateway → subnet → devices. Compose projects stay
  collapsed in this view (the tree layout cannot place compound boxes). Positions are not saved;
  the organic view keeps its own.

## Notes, history, quick actions, exports — lot 1 (2026-12-13)

Asked: anomaly detection, a usable map, quick actions, TLS/web inventory, history and exports,
simple deployment. Answers: **no external notification channel** (alerts stay in Constellation);
**push and publish after each lot**. Lot 1 covers notes, history, Wake-on-LAN, shortcuts, exports.

- **Schema v2** (append-only migration): `annotations` (notes, tags, owner, critical, approved;
  keyed by device id, no foreign key so notes survive "Oublier" until the id is reused),
  `device_events` (per-device history, kept 90 days) and `alerts` (used from lot 2; one live alert
  per key thanks to a partial unique index). Existing devices are marked approved by the migration.
- **Baseline**: devices found by the very first discovery are approved; later ones are "Nouveau"
  (blue on the map) until validated one by one or with "Tout valider".
- **History events** are written by `store::ingest` only: `new`, `online`, `offline`, `ip_change`,
  `ip_reassigned` (both sides), `port_opened` / `port_closed` (only after a previous deep scan and
  only if the new scan found ports, so a failed scan never reads as "everything closed").
- **Wake-on-LAN**: magic packet on UDP 9 to each local subnet broadcast and 255.255.255.255; LAN
  only, no-op in demo mode.
- **Shortcuts** derive from open ports (web UIs on 80/443/8080/…, SMB, `ssh user@ip` copied).
- **Exports**: CSV gains owner, tags, critical and notes columns (GLPI / NetBox import);
  `format=ssh` builds a `~/.ssh/config` for Linux hosts or hosts with port 22 open, with an
  optional validated `user`.

## Observation engine, ARP analysis, alert engine — schema v3 (2026-12-13)

Approved plan: `docs/platform/NETWORK_INTELLIGENCE_PLAN.md`, with these answers: passive capture
opt-in (`PASSIVE=false` by default) with `CAP_NET_RAW` rather than root; AF_PACKET instead of
libpcap; no DNS name, no SNI, no browsing history stored; SNMP v2c read-only first, communities
never logged, ready for v3; order: database + `arp.rs` + observations + alerts, then TLS, mDNS,
SSDP, passive capture, SNMP, Docker image. Map colours from real backend states only.

- **Schema v3**: `mac_identities` (every MAC → device, U/L bit), `arp_observations` (IP↔MAC
  bindings with episodes, 7 days), `network_policies` (critical network, allowed DHCP servers).
  Tables for later steps (certificates, announcements, links) come with those steps, not empty now.
- **Observation engine** (`observe.rs`, `store/observe.rs`): every collector (discovery today,
  passive capture and remote collectors later) emits `Observation`s in a `Batch` tagged with its
  collector id. Discovery and passive capture never depend on each other.
- **Proxy-ARP**: a MAC answering for more than 10 IPs no longer becomes the identity of those IPs
  (only of the gateway's own IP); the device is flagged `meta.proxy_arp` and classified router.
- **Alert engine** (`store/alerts.rs`): rules compute live conditions; alerts open, refresh,
  escalate and resolve automatically, one live alert per key. Rules: critical machine down > 2 min,
  service down on a critical machine, risky port opened after the baseline, unknown device seen on
  a critical network, IP conflict (two MACs with overlapping episodes), gateway ARP spoofing
  (critical), gateway MAC change. Evaluated after each scan and every 30 s. Rogue DHCP waits for
  the passive capture (the allowed servers can already be set).
- **Notifications**: journal, alert centre, SSE `alert` event, opt-in browser notification. Nothing
  leaves Constellation.
- **Map**: ring colour = worst live alert (orange warning, red critical), double ring = security
  alert, blue = new device, dashed grey = offline, icon colour = device type. All from the backend.

## TLS certificates and web interfaces — schema v4 (2026-12-13)

- **When**: right after each deep scan, on the web ports of the IPs it analysed (inventory or
  validated manual targets: the authorized scope). One GET for the page, one for the favicon, at
  most three redirects, always on the same host; 4 probes at a time, 6 s timeout, page read up to
  256 KB, icon up to 128 KB. No credentials, no form, no link followed to another host.
- **TLS**: reqwest/rustls already in the binary; the certificate is read (`tls_info`), not
  trusted. Parsed by a ~200-line DER walker (`scan/x509.rs`) instead of an ASN.1 crate, to keep the
  Pi binary small. Only certificates *served* by LAN devices are stored, never visited sites.
- **Favicon hash**: MurmurHash3 x86-32 of the base64 text with a newline every 76 characters,
  identical to Shodan's `http.favicon.hash` (checked against Python `mmh3`).
- **Storage**: `tls_certs` and `web_services` (schema v4), filled through the observation engine;
  kept 30 days after the last sighting. A changed certificate writes `cert_renewed` in the history.
- **Alert**: certificate expiry at D-30 (info), D-7 (warning), D-1 or expired (critical); the
  alert escalates (and notifies) at each threshold and resolves when the certificate is renewed.
- **UI**: "Services web" in the device card, a "Services web" view of the Tableau (inventory of
  admin interfaces with title, server, issuer and countdown), page titles on the shortcut buttons.

## mDNS and SSDP announcements — schema v5 (2026-12-13)

- **Active, one-shot, independent of passive capture**: after each fast scan, a legacy unicast
  mDNS query (RFC 6762 §6.7, from an ephemeral port, so no need to bind 5353 next to Avahi) and an
  `M-SEARCH ssdp:all` are sent on each kept interface whose subnet is in the authorized scope
  (`IP_MULTICAST_IF` via `socket2`, already in the dependency tree). Answers are collected for
  1.5 s (+1 s for types learnt from `_services._dns-sd._udp`) and 2.6 s; only sources inside the
  scope are kept. No capability needed. `LAN_DISCOVERY=false` turns it off.
- **Parsing**: a small DNS parser (compression, loop and bounds checks) for PTR / SRV / TXT
  instead of a DNS crate. SSDP headers parsed by hand; the UPnP description (root `<device>` only)
  with quick-xml, already used for nmap.
- **Scope of HTTP fetches**: a description is fetched only if its LOCATION is plain `http` on the
  answering IP itself, no redirect, 2 s timeout, 64 KB, at most 24 per pass, cached 24 h.
- **Minimization**: TXT records are reduced to a whitelist of technical keys (model, manufacturer,
  type, friendly name, port, host); free text such as `note` or admin URLs is dropped. Rows are
  kept 30 days after the last sighting.
- **Use**: `announcements` table (schema v5) through the observation engine. Unambiguous hints
  feed the category (IPP → printer, IGD → router, Google Cast / MediaRenderer → TV, HomeKit /
  Matter / ESPHome → IoT, Apple model identifiers, Synology / QNAP); AirPlay or SMB alone are not
  hints, Macs announce them too. The hint ranks after the gateway role and before ports. A host
  without a DNS name takes its announced name (UPnP friendly name, cast name, then instance).
- **UI**: "Annonces réseau" in the device card.

## Container access, Traefik, labels and live logs — dockpeek features, lot A (2026-12-13)

Request: "add dockpeek's features". Split in three lots; this one has no new permission and no
outbound call.
- **Labels**: `constellation.{link,https,ports,tags,port-range-grouping}`, with the `dockpeek.*`
  names accepted as a fallback so existing compose files work. Parsed in the scanner
  (`scan/docker_labels.rs`) and stored as `meta.links`; only these labels and the Traefik router
  rules are read, because other labels can hold secrets (basic-auth hashes). A `link` must be
  http(s).
- **Traefik**: `Host(...)` (several hosts, backticks or quotes) and a single `PathPrefix(...)` of
  `traefik.http.routers.*.rule`; https when the router has TLS options or a `websecure`-style
  entrypoint; `traefik.enable=false` hides them. `HostRegexp` / `HostSNI` are ignored.
- **One-click ports**: computed in the browser from the published ports: wildcard binds open on
  the Docker host's IP (the `self` device), loopback binds are shown but not linked, IPv4 and
  IPv6 duplicates are merged, 5+ consecutive ports become a range (dockpeek's default).
  443 / 8443 / 9443 or a `https` label open in https.
- **Registry link**: Docker Hub, ghcr.io, quay.io, lscr.io, mcr; the browser opens it, the server
  makes no call.
- **Live logs**: `GET /api/devices/{id}/logs` streams the Docker logs API as SSE (tail 300 by
  default, at most 5000, follow). Lines are cleaned of ANSI sequences, capped at 4 KB, never
  stored; the stream stops when the browser closes the viewer. Outside the request timeout, like
  `/api/events`, and behind the same authentication.
- **UI**: a "Conteneurs" view in the Tableau (project, image, state, port links, Traefik routes,
  tags as search filters, logs button), an "Accès" section and a "Journaux" button in the card.
- **Next lots**: multiple Docker hosts (v0.8.0), then opt-in image update checks
  (`IMAGE_UPDATE_CHECK=false` by default, the only outbound call) and opt-in container actions
  (`DOCKER_ACTIONS=false` by default, needs write access to the socket).

## Multiple Docker hosts — dockpeek features, lot B (2026-12-13)

- **Configuration**: dockpeek's variables, `DOCKER_HOST_N_{URL,NAME,PUBLIC_HOSTNAME}` (N = 1…32),
  next to `DOCKER_HOST` (+ `_NAME`, `_PUBLIC_HOSTNAME`). When only numbered hosts are set, the
  default socket is not added. URLs: `unix://`, `tcp://`, `http://` (TLS client certificates are
  not supported yet).
- **Identity without migration**: the first host keeps the historical ids (`ctr:<name>`,
  `docker:<net>`), the others are prefixed with their stable key (`ctr:h2/<name>`,
  `docker:h2/<net>`), so two daemons can run containers or networks with the same name. Each row
  records its daemon (`meta.docker_host`); pruning after a scan only touches that daemon's rows
  (rows without the field belong to the primary daemon). Keys come from the variable number, not
  from the display name, so renaming a host keeps its history.
- **Anchor**: `DOCKER_HOST` and unix sockets run on this machine (`self`). A remote daemon is
  attached to the inventory device holding the IP (or host name) of its URL, else of its public
  host name; its engine info goes to that device's `meta.docker`, its networks hang from it on
  the map, and its host-mode containers get its IP. Unknown machine: the networks float.
- **Scope**: containers of a remote daemon are never nmap targets (their bridge addresses are on
  another machine); the deep-scan target query excludes them, and rule 6 (a "host" that is really
  a container) only uses local container addresses.
- **Failures**: each daemon is read on its own; an unreachable one is logged once until it comes
  back and does not stop the others. The Docker scan is "skipped" only when every daemon is down.
- **Links**: published ports open on the daemon's public host name, else its anchor's IP.
- **Demo**: a second daemon on the NAS (Jellyfin, Immich, qBittorrent with a port range).

## Updater without the GitHub API, changelog after each update (2026-12-13)

- `constellation-update` failed with HTTP 403: `api.github.com` allows 60 anonymous calls per hour
  and per IP. The latest tag is now read from the redirect of
  `github.com/<repo>/releases/latest` (no rate limit), with the API only as a fallback; assets
  were already downloaded from `releases/download`, which is not rate limited either.
- `CHANGELOG.md` (French, user-facing) is shipped in each archive and used as the release notes.
  After a successful update the script prints every section newer than the installed version, up
  to the new one, and keeps the file in `/usr/local/share/doc/constellation/`.


## Image update checks and container actions (dockpeek lot C, 2026-12-13)

- **Opt-in outbound call** (`IMAGE_UPDATE_CHECK`, default false): the one exception to "no
  outbound call at runtime", approved by the owner. Only a `HEAD` of
  `/v2/<repo>/manifests/<tag>` is sent (with the anonymous bearer token the registry asks for);
  a GET of the manifest is used only when a registry omits `Docker-Content-Digest`. No image
  layer, no inventory data, no identifier. Off: nothing leaves the process.
- **Comparison**: the registry digest of the tag (an index for multi-arch images) is compared with
  the image's `RepoDigests` for that repository. No matching repo digest (built locally, pinned
  by digest, loaded from a tarball) gives "unknown", never a guessed "update available".
- **Storage**: schema v6 `image_checks(host_key, image)`, one row per image and Docker host (two
  containers of one image share a check). Reused for 6 h unless forced from the UI; rows of
  images no longer in use are dropped at the next save. Checks run after each Docker scan, four
  at a time, one batch at a time.
- **Actions** (`DOCKER_ACTIONS`, default false): start, stop, restart, update. They run in the
  background (202) and report to the journal, then trigger a Docker scan. One action at a time
  per container. Refused on Constellation's own container (hostname = short container id, or
  image named `constellation`).
- **Update = pull + recreate**, as `docker compose up` would: the image is pulled by its
  reference, the old container is stopped and renamed `<name>-constellation-old`, a new one is
  created from its inspect data (Config, HostConfig, the network of NetworkMode at create time
  and the others connected afterwards, for API 1.41), started if the old one was running, then the
  old one is removed. Any failure after the rename removes the new container and puts the old one
  back. The default hostname (short id) and the addresses Docker assigned are not copied; user
  aliases, static IPs, links and driver options are.
- **Environment variables**: SPEC forbids reading them. Recreating a container needs them, so they
  go from the inspect answer to the create request in memory only: never stored, logged,
  returned by the API or shown. This is the only place they are read, and only when the user
  confirms an update.
- **Demo**: both features are on; the "registry" is simulated (`demo_remote_digest`), and actions
  change the simulated daemons.

## Port inventory (portracker features, 2026-12-13)

- The owner asked for "protracker" features, read as portracker (a self-hosted port tracker).
  Kept: host listening ports with their process, internal container ports, conflicts, free-port
  finder. Not kept for now: TrueNAS integration, peer instances (they belong to the planned
  remote-collector architecture).
- **Listening ports** come from `/proc/net/{tcp,tcp6,udp,udp6}` (TCP in LISTEN, UDP unconnected),
  owners from `/proc/<pid>/fd` socket inodes and `/proc/<pid>/comm`. No extra dependency, no
  `ss`/`lsof` process. Only the process name and pid are read (never the command line or the
  environment). They are read after each fast scan, in `spawn_blocking`, and stored as
  `meta.listeners` of the `self` device (latest snapshot, no history: no schema change).
  Families and addresses are merged per (proto, port, pid); at most 1024 entries.
- **Container ports**: `docker inspect` gives the declared ports (`Config.ExposedPorts` plus the
  keys of `HostConfig.PortBindings`, at most 100) and the configured bindings, which `docker ps`
  drops while a container is stopped. Stored as `meta.exposed` and `meta.port_bindings`.
- **Inventory and conflicts are computed in the browser** from the state it already has: no new
  API. A conflict is two different owners claiming one (machine, proto, port) with overlapping
  bind addresses (a wildcard overlaps everything). Sockets held by `docker-proxy` for a running
  local container are folded into that container's row, so a published port is not a conflict
  with itself. Free ports skip this machine's sockets and every local container binding, stopped
  ones included.
- **Demo**: simulated sockets, and a stopped `uptime-kuma` whose binding (8080) collides with
  Constellation, to show a conflict.

## UI/UX pass: tabs, feature settings, current network only (2026-12-16)

- **Audit first** (demo, light/dark, desktop/phone). Found: secondary text under WCAG AA
  (`faint` #A3A3A3 on white, 2.5:1), map labels at 11.5 px and pale edges, four alert toasts
  stacked over the content at each deep scan (info-level ones included), the phone tab bar
  wrapping its fifth item, a three-line warning banner on phones, the legend covering the map.
- **Colors**: `muted` #636363 / #A3A3A3 (light / dark), `faint` #8A8A8A / #7A7A7A, map edges
  #B5B5B5 / #4D4D4D. Map labels 13 px.
- **Tabs**: Appareils, Conteneurs, Ports, Services web become routes (`#/containers`,
  `#/ports`, `#/web`) rendered by the table view; the in-page mode switch is gone. Labels turn
  into icons under 1280 px. Phones: four tabs and a "Plus" menu.
- **Features as settings**: `Settings.features` (`lan_discovery`, `image_update_check`,
  `docker_actions`), optional so settings saved earlier keep the environment's values. The
  environment still gives the defaults; "reset" restores them. Container actions cannot be
  turned on from the UI without a password unless `DOCKER_ACTIONS=true` was set: without auth,
  anyone reaching the port could stop or replace services. Demo: features default on.
- **Current network only**: a network is "live" when one of its interfaces is online. The map
  hides the others, with offline devices, unless "Anciens réseaux et hors ligne" is on (a
  per-browser preference, off by default). Nothing is deleted: history stays, and the stale-device
  retention (`STALE_DAYS`) still applies.
- **Topology layout by default**: Internet → gateway → switches → devices reads like a homelab
  diagram; the organic layout stays one click away and is remembered.
- **Toasts**: alerts within 700 ms are merged into one toast; info alerts are not toasted; at
  most three toasts at once.

## Ten sections, monitoring and traffic capture (2026-12-16)

- **Navigation**: the user asked for ten sections (Overview, Devices, Network Map, Port
  Scanner, Monitoring, Traffic, Security, Alerts, Scan History, Settings). Ten labels do not
  fit a top bar, so the shell now has a left sidebar (icons only between 768 and 1279 px, a tab
  bar plus a « Plus » menu on phones). Containers and web services stay as sub-tabs of Devices;
  the journal keeps its dock and a sidebar entry. Old hashes (`#/table`) are aliases.
  Settings became a page (the modal could not hold the account section and was the only
  non-page view).
- **Monitoring uses what scans already see.** Availability is rebuilt from the
  `online` / `offline` / `new` device events (no new polling); the state before the first event
  in the window is the opposite of that event, and the window starts at `first_seen`. A host
  seen for zero seconds gets no figure rather than a made-up 100 %. Latency is nmap's
  `<times srtt>` from the discovery scan (microseconds), stored in `latency_samples` (schema
  v7) for 7 days, about one row per host per fast scan. Resolution is the fast-scan interval,
  which the UI says.
- **Traffic capture with tcpdump, not libpcap bindings.** Spawning `tcpdump -w -` (argument
  array, `-n` so no DNS lookups, snaplen 96, filter `ip`) and parsing classic pcap ourselves
  avoids a C dependency and keeps the binary small for the Pi. Only link, IPv4 and the first
  4 bytes of TCP/UDP are decoded (Ethernet with VLAN tags, Linux cooked v1/v2, raw IP). Stats
  are in memory and bounded (4096 flows, 2048 hosts, 60 one-minute buckets, 200 recent
  packets): nothing about traffic touches the disk, and memory stays small. Flows are keyed
  client → server:port, the lower port being the service. The capture is opt-in
  (`TRAFFIC_CAPTURE`, or the settings) because it reveals who talks to whom; the UI states
  that a switched network only shows this host's traffic plus broadcast and multicast. The
  interface defaults to the one facing the gateway (`any` would count Docker traffic several
  times: veth, bridge and uplink). Demo mode simulates flows between the demo hosts.
- **Security findings are computed in the browser** from the snapshot and the open alerts
  (risky ports, certificates, Docker risks, port conflicts, unreviewed devices, auth off).
  They are observations with advice, not a vulnerability audit, and the page says so. The score
  is indicative (100 minus 20 / 6 / 1 per critical / warning / info finding).
- **Accounts**: authentication is still one environment-defined account. The Settings page
  says so plainly instead of offering user management that does not exist.

## Web update and neutral shell (2026-12-16)

- **The server does not update itself; it asks systemd to.** `POST /api/system/update/apply`
  runs `systemd-run --unit=constellation-web-update.service --property=Type=oneshot --no-block
  /usr/local/bin/constellation-update` (argument array). The transient unit outlives the
  service restart that the updater performs, and the updater keeps its download, SHA-256 check,
  health check and automatic rollback. Rollback is `constellation-update --rollback`, which
  swaps `constellation.previous` back. The job (kind, versions, start) is kept in the settings
  table; at startup `finalize` compares versions and logs the result. Progress is read with
  `systemctl show` and `journalctl -o cat`.
- **Guard rails.** Updating is refused (409, French reason) in demo mode, without systemd, without
  the installed updater, when not running as root, and when authentication is off: an open
  dashboard must not let anyone on the LAN swap the binary.
- **Outbound call, on demand or opt-in.** The check reads the redirect of
  `github.com/{repo}/releases/latest` (no API token, no rate limit) and the tagged
  `CHANGELOG.md` from raw.githubusercontent.com. It runs when the user presses the button, or
  daily with `UPDATE_CHECK` / the feature flag. Nothing is sent but the request itself. The
  installed version's notes come from the CHANGELOG embedded at build time, so they show offline.
- **Nightly timer toggle.** `systemctl enable|disable --now constellation-update.timer`;
  `update.sh` now only enables the timer when it creates it, so a choice made in the UI sticks.
- **Shell style.** A neutral shadcn-like zinc palette (light and dark), grouped and collapsible
  sidebar, content in an inset panel, breadcrumb, user and version at the foot of the sidebar.
  Generic look with our own name and logo; no third-party branding. First launch follows the
  system theme.

## Alert notifications: ntfy, Gotify, webhook (2026-12-16)

- **This revises "alerts stay inside Constellation".** Sending alerts out is the most requested
  thing for a monitoring tool, and it remains opt-in: nothing is sent until the user enables a
  channel and gives its address, and demo mode never sends. These are the only outbound calls
  besides the image and release checks, and they go only where the user pointed them.
- **Three channels, fixed.** ntfy (JSON publishing to the server root, so titles can be UTF-8),
  Gotify (`/message` with `X-Gotify-Key`) and a generic JSON webhook. The webhook also fills
  `text` and `content`, read by common chat services, instead of adding one integration per
  service.
- **Grouping.** The notifier follows the event bus (`Alert`, and the new `AlertResolved` that
  browsers do not receive). Alerts within 3 s of the first one go in one message; a scan that
  opens ten alerts sends one summary. Sending happens in a spawned task so slow servers do not
  make the bus lag.
- **Secrets.** The configuration lives in the settings table under `notify.config`, apart from
  the general settings (so "reset to environment values" does not wipe it). Tokens are never
  returned: the API sends `token_set`; on input, a missing or null token keeps the stored one and
  "" removes it. Error messages drop the URL (`reqwest::Error::without_url`), since webhook
  URLs often carry a secret. Without `AUTH_PASSWORD` anyone on the LAN can still read the
  webhook URL in the settings, as with the rest of the interface.

## Docker image (2026-12-16)

- **Two targets in one Dockerfile.** `runtime` (default) builds from source: frontend on the
  build platform (plain JS), then a static musl binary with `rust:1-alpine`, dependencies cached
  with BuildKit cache mounts rather than cargo-chef (no extra tool, same effect). `prebuilt`
  copies `dist/docker/<arch>/constellation`: the release workflow reuses the binaries it already
  cross-compiles with `cargo zigbuild`, so the arm64 image never compiles Rust under QEMU (only
  `apk add` runs emulated). CI builds `runtime` for amd64 and starts it in demo mode until the
  health check passes, so the from-source path stays tested.
- **Runtime**: `alpine:3.22` with nmap, nmap-scripts, tcpdump (traffic capture), iproute2 (`ip -j`;
  BusyBox `ip` has no JSON output), ca-certificates, tini, tzdata. Root with `NET_RAW` and
  `NET_ADMIN` only, read-only root filesystem, tmpfs `/tmp`, `no-new-privileges`, host network
  (ARP, multicast discovery and capture need the LAN). Release profile stays `opt-level = "z"`:
  the static binary is 8.4 MB and the measured idle RSS of the demo is about 4 MB.
- **Updates in Docker** are the image's job: `/.dockerenv` makes the update page show
  `docker compose pull && docker compose up -d` instead of offering a button.
- Images: `ghcr.io/<owner>/constellation:{latest,X.Y,X.Y.Z}`, pushed by the release workflow
  with the job token (`packages: write`).


## Updater: database backup and restore (2026-12-23)

- **Stop, copy, swap, start.** `update.sh` copies the database (and a leftover WAL) only while the
  service is stopped, to `DATA_DIR/backups/previous.db` (0600), paired with
  `constellation.previous`. A lock prevents two runs at once. Free space is checked before the stop,
  and any exit after it, signals included, starts the service again.
- **Schema of the previous binary.** It is read from the backup, not from the binary: that binary had
  migrated the database when it started, so the backup's `user_version` is its own. The script reads
  the 4 bytes at offset 60 of the SQLite header, so the Pi does not need the `sqlite3` command. With
  a non-empty WAL the header may be out of date: the schema counts as unknown.
- **Manual rollback** restores the backup only if the current schema is newer; otherwise the current
  database is kept and nothing is lost. If the schema is unknown, the old binary is tried on the
  current database first, since it refuses a newer schema without changing it. Without a backup
  (second rollback in a row), the current database is copied before the swap, and the rollback is
  refused if the disk has no room for it. After a failed update the backup is always
  restored. The replaced database is moved aside, never deleted at once: the last 2 for rollbacks,
  the last 1 for failed updates (a nightly failure must not push out a rollback's copy).
- **No way out between the swap and the verdict.** Signals and failed commands are ignored until the
  health check has decided, so an interrupted run cannot leave a broken version in place.
- **Same binary again** (`--force`, or a service that did not answer): the previous binary and its
  database are left alone, otherwise a working way back would be replaced by a copy of the present.
- **No terminal, no question.** The web interface has its own confirmation, so the script never waits
  for input without a terminal; at a terminal, no answer within 60 s cancels.
- **Tests**: `deploy/tests/update_test.sh`, with real SQLite files and fake system commands. It is
  not in `deploy/pi/`, which is copied into the release archives.

## Shutdown with open streams (2026-12-23)

- Event and container log streams never end by themselves, so the graceful shutdown waited for the
  browsers to leave, until systemd killed the process without a WAL checkpoint. They now end when
  the process is asked to stop, and any other open request is dropped after 5 s.

## Ignored alerts and maintenance (2026-12-23)

- **Ignore** is the former "seen" (`acked`) under a clearer name: the engine already reopened an
  acknowledged alert whose severity rises. `restore` undoes it.
- **Maintenance** holds back the alerts of one device for 1, 4 or 24 h, never longer. Alerts are
  still recorded and shown as waiting; only their sending (channels and browser) stops.
  `SECURITY_KINDS` are always sent.
- **At the end**, planned or by hand, every alert of the device that is still open is sent, except
  the ignored ones. This includes alerts already sent before the maintenance: a reminder is safer
  than a silence.
- **Stored in the settings table** (`alerts.maintenance`: device → start and end), so there is no
  migration and an older version ignores it. A clock set back to before the start ends the
  maintenance, so a Pi without a hardware clock cannot stay silent.
- **Ignoring** sends the severity on screen: if the alert got worse meanwhile, the server refuses
  (409), since nothing would bring a critical alert back.

## Overview, map and search (2026-12-23)

- **Overview** starts with what to deal with: findings and alerts merged, each problem once, one
  action per row.
- **Docker is a layer of the map**, off by default and remembered in the browser.
- **Colours**: a status colour is on an icon, never the only carrier of text, to keep AA contrast
  with the existing tokens.
- **Global search** (Ctrl+K) works on the loaded state, without a new endpoint; `/` still filters the
  current page.

## Network map as a tree (2026-12-23)

- **HTML instead of a graph**: names stay readable without zooming, on a phone too, and the keyboard
  and screen readers work. Cytoscape and fcose are removed (about 580 kB), with the organic and
  topology views and the `f` and `r` shortcuts.
- **Links do not depend on Omada**: `frontend/src/graph/links.ts` turns each source into links that
  are certain or supposed. Another controller, or LLDP, is one more function in `SOURCES`.
- **Down, cut, absent**: *down* is fixed equipment, a critical device or a container in error. *Cut*
  needs a certain link, a parent that is down or cut with nothing answering behind it, and a device that stopped within three
  scans of it. Anything else is *absent*. A supposed link is dashed and never used to deduce a cut.
- **Unknown connections** go to a dashed zone per subnet, so the map is useful without a controller.
- **Last known link**: Omada only lists connected clients, so `apply_l2` keeps the link of a device that
  is neither listed nor answering, marked `stale`. It is cleared when the device answers without being
  listed (it may have moved) and replaced when it is listed again. Equipment the controller reports
  as disconnected keeps its uplink the same way.
- **Tabs replace the sidebar** on every page, to give the map the full width.
- **IBM Plex Sans and Mono** (OFL-1.1, embedded) replace Inter and JetBrains Mono.
