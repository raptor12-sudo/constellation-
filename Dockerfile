# syntax=docker/dockerfile:1
#
# Constellation image (amd64 and arm64), see SPEC §11 and README "Docker".
#
#   docker build -t constellation .                  # builds everything from source
#   docker build --target prebuilt -t constellation . # CI: copies dist/docker/<arch>/constellation
#
# The CI builds the static musl binaries once (cargo zigbuild) and uses the `prebuilt` target,
# so arm64 images do not compile Rust under emulation.

# ---------------------------------------------------------------- frontend (any arch: plain JS)
FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY design/tokens.json /src/design/tokens.json
COPY frontend/ ./
RUN npm run build

# ---------------------------------------------------------------- backend (static musl binary)
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev gcc
WORKDIR /src
COPY CHANGELOG.md ./
COPY backend/ backend/
COPY --from=web /src/frontend/dist frontend/dist
WORKDIR /src/backend
# Cache mounts keep the registry and the compiled dependencies between builds.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/backend/target \
    cargo build --release --locked && cp target/release/constellation /constellation

# ---------------------------------------------------------------- runtime
FROM alpine:3.22 AS base
# nmap: discovery and port scans; tcpdump: optional traffic capture; iproute2: `ip` for the
# interfaces and routes; tini: PID 1. No Python, no Node.
RUN apk add --no-cache nmap nmap-scripts tcpdump iproute2 ca-certificates tini tzdata
ENV DATA_DIR=/data \
    PORT=8080 \
    BIND_ADDR=0.0.0.0
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD h="$BIND_ADDR"; \
        case "$h" in ""|0.0.0.0) h=127.0.0.1 ;; ::) h="[::1]" ;; *:*) h="[$h]" ;; esac; \
        wget -q -O /dev/null "http://$h:${PORT:-8080}/api/health" || exit 1
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/constellation"]
LABEL org.opencontainers.image.title="Constellation" \
      org.opencontainers.image.description="Carte du réseau local et des conteneurs Docker" \
      org.opencontainers.image.source="https://github.com/raptor12-sudo/constellation-"

# Binary built by the CI (static, one per architecture).
FROM base AS prebuilt
ARG TARGETARCH
COPY dist/docker/${TARGETARCH}/constellation /usr/local/bin/constellation

# Default target: binary built above.
FROM base AS runtime
COPY --from=build /constellation /usr/local/bin/constellation
