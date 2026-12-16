#!/usr/bin/env bash
# Updates Constellation from the latest GitHub release.
# Usage: sudo constellation-update [--force]   (manual)
#        sudo constellation-update --rollback (back to the previous binary)
#        constellation-update --auto          (nightly timer; does nothing if AUTO_UPDATE=false)
# The web interface starts it with systemd-run (Réglages → Mise à jour).
# The repository can be overridden with UPDATE_REPO=owner/name (or in /etc/constellation.env).
# The previous binary is kept and restored if the new one does not answer after the restart.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "Lancez cette commande avec sudo." >&2; exit 1; fi

conf() { grep -E "^$1=" /etc/constellation.env 2>/dev/null | tail -n1 | cut -d= -f2- || true; }
MODE="${1:-}"
if [ "$MODE" = "--auto" ] && [ "$(conf AUTO_UPDATE)" = "false" ]; then
  echo "Mise à jour automatique désactivée (AUTO_UPDATE=false)."
  exit 0
fi

# Installs that predate the nightly timer get it here (the old updater did not copy it). An
# existing timer is left as it is: it can be turned off from the web interface.
ensure_timer() {
  [ "$(conf AUTO_UPDATE)" = "false" ] && return 0
  if [ ! -f /etc/systemd/system/constellation-update.timer ]; then
    printf '%s\n' '[Unit]' 'Description=Constellation automatic update' 'After=network-online.target constellation.service' 'Wants=network-online.target' '' \
      '[Service]' 'Type=oneshot' 'ExecStart=/usr/local/bin/constellation-update --auto' >/etc/systemd/system/constellation-update.service
    printf '%s\n' '[Unit]' 'Description=Nightly check for a new Constellation release' '' '[Timer]' 'OnCalendar=*-*-* 03:30' \
      'RandomizedDelaySec=45min' 'Persistent=true' '' '[Install]' 'WantedBy=timers.target' >/etc/systemd/system/constellation-update.timer
    systemctl daemon-reload
    systemctl enable --now constellation-update.timer >/dev/null 2>&1 || true
  fi
}
ensure_timer

PORT="$(conf PORT)"
health() { curl -fsS --max-time 5 "http://127.0.0.1:${PORT:-8080}/api/health" 2>/dev/null | grep -o '"version":"[^"]*"' | cut -d'"' -f4 || true; }

# Back to the binary kept by the last update; the current one becomes the "previous".
if [ "$MODE" = "--rollback" ]; then
  if [ ! -f /usr/local/bin/constellation.previous ]; then echo "Aucune version précédente conservée." >&2; exit 1; fi
  FROM="$(health)"
  cp -p /usr/local/bin/constellation /usr/local/bin/constellation.rollback
  install -m 0755 /usr/local/bin/constellation.previous /usr/local/bin/constellation
  mv /usr/local/bin/constellation.rollback /usr/local/bin/constellation.previous
  systemctl restart constellation
  for _ in $(seq 1 15); do
    sleep 2
    NOW="$(health)"
    if [ -n "$NOW" ]; then echo "Retour de ${FROM:-?} à $NOW."; exit 0; fi
  done
  echo "La version précédente ne répond pas : remise de ${FROM:-la version actuelle}." >&2
  cp -p /usr/local/bin/constellation.previous /usr/local/bin/constellation
  systemctl restart constellation
  exit 1
fi

REPO="${UPDATE_REPO:-}"
[ -z "$REPO" ] && REPO="$(conf UPDATE_REPO)"
REPO="${REPO:-raptor12-sudo/constellation-}"
case "$(uname -m)" in
  aarch64) ASSET=constellation-pi-arm64 ;;
  x86_64) ASSET=constellation-linux-amd64 ;;
  *) echo "Architecture non prise en charge : $(uname -m)" >&2; exit 1 ;;
esac

CURRENT="$(health)"
# The latest tag is read from the redirect of github.com/<repo>/releases/latest: unlike
# api.github.com (60 anonymous calls per hour, then HTTP 403), it has no rate limit.
latest_tag() {
  local url
  url="$(curl -fsSIL --max-time 30 -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null || true)"
  case "$url" in
    */releases/tag/*) echo "${url##*/releases/tag/}" ;;
    *) curl -fsSL --max-time 30 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
         | grep -m1 '"tag_name"' | cut -d'"' -f4 || true ;;
  esac
}
LATEST="$(latest_tag)"
if [ -z "$LATEST" ]; then echo "Aucune version publiée sur github.com/$REPO (ou GitHub injoignable)." >&2; exit 1; fi
echo "Version installée : ${CURRENT:-inconnue} — dernière version : ${LATEST#v}"
if [ "${CURRENT}" = "${LATEST#v}" ] && [ "$MODE" != "--force" ]; then
  echo "Déjà à jour."
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BASE="https://github.com/$REPO/releases/download/$LATEST"
curl -fsSL --max-time 300 -o "$TMP/$ASSET.tar.gz" "$BASE/$ASSET.tar.gz"
curl -fsSL --max-time 30 -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"
(cd "$TMP" && grep " $ASSET.tar.gz\$" SHA256SUMS | sha256sum -c -)
tar -C "$TMP" -xzf "$TMP/$ASSET.tar.gz"

cp -p /usr/local/bin/constellation /usr/local/bin/constellation.previous 2>/dev/null || true
# Traffic capture (0.13.0+) needs tcpdump; older installs did not have it.
if ! command -v tcpdump >/dev/null && command -v apt-get >/dev/null; then
  echo "Installation de tcpdump (capture du trafic)…"
  apt-get install -y -qq tcpdump >/dev/null 2>&1 || echo "tcpdump non installé : la capture du trafic restera indisponible."
fi
install -m 0755 "$TMP/$ASSET/constellation" /usr/local/bin/constellation
install -m 0755 "$TMP/$ASSET/update.sh" /usr/local/bin/constellation-update
install -m 0644 "$TMP/$ASSET/constellation.service" /etc/systemd/system/constellation.service
for u in constellation-update.service constellation-update.timer; do
  if [ -f "$TMP/$ASSET/$u" ]; then install -m 0644 "$TMP/$ASSET/$u" "/etc/systemd/system/$u"; fi
done
systemctl daemon-reload
systemctl restart constellation

# What changed between the installed version and this one (sections of CHANGELOG.md newer than
# the installed version, up to the new one).
show_changes() {
  local file="$TMP/$ASSET/CHANGELOG.md"
  [ -f "$file" ] || return 0
  install -d /usr/local/share/doc/constellation
  install -m 0644 "$file" /usr/local/share/doc/constellation/CHANGELOG.md
  echo
  echo "Nouveautés :"
  awk -v from="${CURRENT:-0}" -v to="${LATEST#v}" '
    function cmp(a, b,   x, y, i, n) {
      n = split(a, x, "."); split(b, y, ".")
      for (i = 1; i <= 3; i++) { if (x[i] + 0 != y[i] + 0) return (x[i] + 0 < y[i] + 0) ? -1 : 1 }
      return 0
    }
    /^## / { v = $2; show = (cmp(v, from) > 0 && cmp(v, to) <= 0); if (show) print "\n  Version " v; next }
    /^# / { next }
    show && NF { sub(/^/, "  "); print }
  ' "$file"
  echo
  echo "(Toutes les versions : /usr/local/share/doc/constellation/CHANGELOG.md)"
}

# Health check: restore the previous binary if the new one does not answer within 30 s.
for _ in $(seq 1 15); do
  sleep 2
  if [ "$(health)" = "${LATEST#v}" ]; then
    echo "Constellation mis à jour en ${LATEST#v}."
    show_changes
    exit 0
  fi
done
echo "La nouvelle version ne répond pas : retour à la version précédente." >&2
if [ -f /usr/local/bin/constellation.previous ]; then
  install -m 0755 /usr/local/bin/constellation.previous /usr/local/bin/constellation
  systemctl restart constellation
fi
exit 1
