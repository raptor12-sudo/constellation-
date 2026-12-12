#!/usr/bin/env bash
# Updates Constellation from the latest GitHub release. Usage: sudo constellation-update
# The repository can be overridden with UPDATE_REPO=owner/name (or in /etc/constellation.env).
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "Lancez cette commande avec sudo." >&2; exit 1; fi

REPO="${UPDATE_REPO:-}"
if [ -z "$REPO" ] && [ -f /etc/constellation.env ]; then
  REPO="$(grep -E '^UPDATE_REPO=' /etc/constellation.env | cut -d= -f2- || true)"
fi
REPO="${REPO:-raptor12-sudo/constellation-}"
case "$(uname -m)" in
  aarch64) ASSET=constellation-pi-arm64 ;;
  x86_64) ASSET=constellation-linux-amd64 ;;
  *) echo "Architecture non prise en charge : $(uname -m)" >&2; exit 1 ;;
esac

PORT="$(grep -E '^PORT=' /etc/constellation.env 2>/dev/null | cut -d= -f2- || true)"
CURRENT="$(curl -fsS "http://127.0.0.1:${PORT:-8080}/api/health" 2>/dev/null | grep -o '"version":"[^"]*"' | cut -d'"' -f4 || true)"
LATEST="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | grep -m1 '"tag_name"' | cut -d'"' -f4)"
if [ -z "$LATEST" ]; then echo "Aucune version publiée sur github.com/$REPO." >&2; exit 1; fi
echo "Version installée : ${CURRENT:-inconnue} — dernière version : ${LATEST#v}"
if [ "${CURRENT}" = "${LATEST#v}" ] && [ "${1:-}" != "--force" ]; then
  echo "Déjà à jour."
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BASE="https://github.com/$REPO/releases/download/$LATEST"
curl -fsSL -o "$TMP/$ASSET.tar.gz" "$BASE/$ASSET.tar.gz"
curl -fsSL -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"
(cd "$TMP" && grep " $ASSET.tar.gz\$" SHA256SUMS | sha256sum -c -)
tar -C "$TMP" -xzf "$TMP/$ASSET.tar.gz"

install -m 0755 "$TMP/$ASSET/constellation" /usr/local/bin/constellation
install -m 0755 "$TMP/$ASSET/update.sh" /usr/local/bin/constellation-update
install -m 0644 "$TMP/$ASSET/constellation.service" /etc/systemd/system/constellation.service
systemctl daemon-reload
systemctl restart constellation
echo "Constellation mis à jour en ${LATEST#v}."
