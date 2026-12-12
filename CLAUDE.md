# CLAUDE.md — Constellation

Read `SPEC.md` first. It is the source of truth. Work phase by phase (SPEC §12) and stop for
approval at the end of each phase. Log every structural choice in `DECISIONS.md`.

## Languages
- UI text: **French**. Code, identifiers, comments, commit messages: **English**.

## Layout
- `backend/` — Rust (edition 2024) single binary, embeds `frontend/dist` via `rust-embed`.
- `frontend/` — Vite + TypeScript + Cytoscape, no framework.
- `design/` — OpenPencil files, `tokens.json` (source of `frontend/src/styles/tokens.css`), PNG exports.

## Commands
```bash
# Frontend
cd frontend && npm ci
npm run dev            # http://localhost:5173, proxies /api to :8080
npm run build          # tsc --noEmit && vite build -> frontend/dist
npm run typecheck

# Backend (build the frontend first if you want it embedded)
cd backend
cargo run              # PORT=8080 by default
DEMO=true cargo run    # simulated network, no nmap/docker needed
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Rules (from SPEC §14)
- No `unwrap()` / `expect()` in application code outside initialization; use `thiserror` / `anyhow`.
- Scanners never touch the DB: they return `FastResult` / `DeepResult` / `DockerResult`;
  only `store::ingest` persists.
- nmap is spawned with an **argument array**, never through a shell. Validate every CIDR/IP
  with `ipnet` / `std::net` before passing it.
- No outbound network calls at runtime (no CDN, no telemetry, fonts are self-hosted).
- SQLite access via `spawn_blocking` or a dedicated thread — never block the async runtime.
- Check docs.rs / npm for current API signatures before using a crate; don't guess.
- Small atomic commits. **No push without explicit approval.**
- Keep `cargo clippy -- -D warnings` and `cargo fmt --check` clean.

## Footprint budget
Image < 60 MB, idle RAM < 30 MB, startup < 1 s, targets arm64 (Raspberry Pi 5) and x86_64.
