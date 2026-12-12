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
