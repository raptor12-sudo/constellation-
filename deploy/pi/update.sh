#!/usr/bin/env bash
# Updates Constellation from the latest GitHub release.
# Usage: sudo constellation-update [--force]   (manual)
#        sudo constellation-update --rollback (back to the previous binary)
#        constellation-update --auto          (nightly timer; does nothing if AUTO_UPDATE=false)
# The web interface starts it with systemd-run (Réglages → Mise à jour).
# The repository can be overridden with UPDATE_REPO=owner/name (or in /etc/constellation.env).
# The previous binary and a copy of its database are kept, and restored together if the new version
# does not answer after the restart (see "Database" below).
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "Lancez cette commande avec sudo." >&2; exit 1; fi

# Same value as the service: systemd drops the spaces and the quotes around it.
conf() {
  grep -E "^$1=" /etc/constellation.env 2>/dev/null | tail -n1 | cut -d= -f2- \
    | sed -E "s/^[[:space:]]+//; s/[[:space:]]+\$//; s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/" || true
}
MODE="${1:-}"
if [ "$MODE" = "--auto" ] && [ "$(conf AUTO_UPDATE)" = "false" ]; then
  echo "Mise à jour automatique désactivée (AUTO_UPDATE=false)."
  exit 0
fi

# One run at a time: another one could restart the service while this one copies the database.
exec 9>/run/constellation-update.lock
if ! flock -n 9; then echo "Une mise à jour ou un retour en arrière est déjà en cours." >&2; exit 1; fi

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
# Where the service answers from this machine (same rule in the Dockerfile).
HOST="$(conf BIND_ADDR)"
case "$HOST" in
  ""|0.0.0.0) HOST=127.0.0.1 ;;
  ::) HOST="[::1]" ;;
  *:*) HOST="[$HOST]" ;;
esac
health() { curl -fsS --max-time 5 "http://$HOST:${PORT:-8080}/api/health" 2>/dev/null | grep -o '"version":"[^"]*"' | cut -d'"' -f4 || true; }

BIN=/usr/local/bin/constellation

# ---- Service. Once it is stopped, every exit (error, Ctrl-C, SIGTERM) starts it again.
TMP="$(mktemp -d)"
STOPPED=0
cleanup() {
  rm -rf "$TMP"
  rm -f "$BIN.new" "$BIN.rollback" "$BACKUP.tmp" "$BACKUP.tmp-wal"
  if [ "$STOPPED" = 1 ]; then
    echo "Opération interrompue : redémarrage du service." >&2
    systemctl start constellation || true
  fi
}
interruptible() { trap 'exit 130' INT; trap 'exit 143' TERM HUP; }
uninterruptible() { trap '' INT TERM HUP; }

stop_service() {
  STOPPED=1
  if ! systemctl stop constellation || systemctl is-active --quiet constellation; then
    echo "Le service ne s'arrête pas : opération annulée." >&2
    exit 1
  fi
}
# A failed start is not fatal here: the health check decides.
start_service() { systemctl start constellation || true; STOPPED=0; }

# Waits up to 30 s for version $1 (any version if empty) and prints the one that answers.
wait_health() {
  local now
  for _ in $(seq 1 15); do
    sleep 2
    now="$(health)"
    if [ -n "$now" ] && [ "$now" = "${1:-$now}" ]; then echo "$now"; return 0; fi
  done
  return 1
}

# ---- Database. Files are only copied or replaced while the service is stopped. A WAL left by a
# killed service holds committed data, so it always goes with its database.
DATA_DIR="$(conf DATA_DIR)"
DATA_DIR="${DATA_DIR:-/data}"
DB="$DATA_DIR/constellation.db"
case "$(conf DEMO | tr '[:upper:]' '[:lower:]')" in true|1|yes|on) DB="$DATA_DIR/constellation-demo.db" ;; esac
BACKUPS="$DATA_DIR/backups"
BACKUP="$BACKUPS/previous.db" # Written just before the last update; goes with $BIN.previous.
trap cleanup EXIT
interruptible

size_kb() { { du -k "$@" 2>/dev/null || true; } | awk '{ n += $1 } END { print n + 0 }'; }
# Fails unless directory $1 has room for a copy of the other arguments, plus 20 MB.
check_space() {
  local dir="$1" free need
  shift
  need=$(($(size_kb "$@") + 20480))
  free="$(df -Pk "$dir" | awk 'NR == 2 { print $4 }')"
  if [ "${free:-0}" -lt "$need" ]; then
    echo "Espace disque insuffisant dans $dir : $((need / 1024)) Mo nécessaires, $((${free:-0} / 1024)) Mo libres." >&2
    return 1
  fi
}

# move_db FROM TO: database and WAL. The WAL goes first: a database never meets another one's.
move_db() {
  rm -f "$2-wal" "$2-shm"
  if [ -s "$1-wal" ]; then mv "$1-wal" "$2-wal"; fi
  mv -f "$1" "$2"
}

# Schema version of a database: PRAGMA user_version, a big-endian integer at offset 60 of the
# file. Prints nothing if it cannot be trusted (not SQLite, or changes still in the WAL).
schema() {
  [ -f "$1" ] && [ ! -s "$1-wal" ] && [ "$(head -c 15 "$1")" = "SQLite format 3" ] || return 0
  od -An -tu1 -j60 -N4 "$1" | awk 'NF == 4 { print (($1 * 256 + $2) * 256 + $3) * 256 + $4 }'
}

# Puts the backup in place of the current database, which is kept as $BACKUPS/<label>-<date>.db
# (path in ASIDE). Only the <keep> most recent ones are kept. Renames only: needs no disk space.
ASIDE=""
restore_db() {
  local label="$1" keep="$2" old
  if [ -f "$DB" ]; then
    ASIDE="$BACKUPS/$label-$(date +%Y%m%d-%H%M%S).db"
    move_db "$DB" "$ASIDE"
    chmod 0600 "$ASIDE"*
  fi
  move_db "$BACKUP" "$DB"
  # Dated names: the glob sorts them from the oldest to the newest.
  set -- "$BACKUPS/$label"-*.db
  while [ "$#" -gt "$keep" ]; do old="$1"; shift; rm -f "$old" "$old-wal"; done
}

# Back to the binary kept by the last update; the current one becomes the "previous".
swap_binaries() {
  mv -f "$BIN.new" "$BIN"
  mv -f "$BIN.rollback" "$BIN.previous"
}
prepare_swap() {
  install -m 0755 "$BIN.previous" "$BIN.new"
  install -m 0755 "$BIN" "$BIN.rollback"
}

if [ "$MODE" = "--rollback" ]; then
  if [ ! -f "$BIN.previous" ]; then echo "Aucune version précédente conservée." >&2; exit 1; fi
  FROM="$(health)"
  prepare_swap
  stop_service
  # The previous binary refuses a database with a newer schema than its own. Its own is the one of
  # the backup: that binary had migrated and used this database until the update. With the same
  # schema, the current database is kept and nothing is lost.
  RESTORE=0
  if [ -f "$BACKUP" ]; then
    HAVE="$(schema "$DB")"; WANT="$(schema "$BACKUP")"
    if [ -z "$HAVE" ] || [ -z "$WANT" ] || [ "$HAVE" -gt "$WANT" ]; then RESTORE=1; fi
  else
    echo "Aucune sauvegarde de la base : essai de la version précédente avec la base actuelle."
  fi
  if [ "$RESTORE" = 1 ]; then
    echo "ATTENTION : la version précédente ne sait pas lire la base actuelle. La base sauvegardée le $(date -r "$BACKUP" '+%d/%m/%Y à %H:%M') sera restaurée."
    echo "Tout ce qui a été enregistré depuis (appareils, notes, historique, réglages) n'y figurera pas. La base actuelle sera conservée dans $BACKUPS, sans être fusionnée."
    # Without a terminal (web interface, which has its own confirmation), never wait for input.
    if [ -t 0 ]; then
      ANSWER=""
      read -r -t 60 -p "Continuer ? [o/N] " ANSWER || echo
      case "$ANSWER" in o|O|oui|Oui|OUI) ;; *) echo "Retour en arrière annulé." >&2; exit 1 ;; esac
    fi
  fi
  uninterruptible
  if [ "$RESTORE" = 1 ]; then restore_db before-rollback 2; fi
  swap_binaries
  start_service
  interruptible
  if NOW="$(wait_health)"; then
    echo "Retour de ${FROM:-?} à $NOW."
    if [ -n "$ASIDE" ]; then echo "Base d'avant le retour en arrière : $ASIDE"; fi
    if [ "$(conf AUTO_UPDATE)" != "false" ]; then
      echo "La mise à jour automatique réinstallera la dernière version cette nuit. Pour rester sur $NOW : AUTO_UPDATE=false dans /etc/constellation.env."
    fi
    exit 0
  fi
  echo "La version précédente ne répond pas : remise de ${FROM:-la version actuelle}." >&2
  prepare_swap
  stop_service
  uninterruptible
  if [ -n "$ASIDE" ]; then move_db "$DB" "$BACKUP"; move_db "$ASIDE" "$DB"; fi
  swap_binaries
  start_service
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

BASE="https://github.com/$REPO/releases/download/$LATEST"
curl -fsSL --max-time 300 -o "$TMP/$ASSET.tar.gz" "$BASE/$ASSET.tar.gz"
curl -fsSL --max-time 30 -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"
(cd "$TMP" && grep " $ASSET.tar.gz\$" SHA256SUMS | sha256sum -c -)
tar -C "$TMP" -xzf "$TMP/$ASSET.tar.gz"

# Traffic capture (0.13.0+) needs tcpdump; older installs did not have it.
if ! command -v tcpdump >/dev/null && command -v apt-get >/dev/null; then
  echo "Installation de tcpdump (capture du trafic)…"
  apt-get install -y -qq tcpdump >/dev/null 2>&1 || echo "tcpdump non installé : la capture du trafic restera indisponible."
fi

# Everything that can be prepared or refused comes before the stop.
if [ ! -f "$DB" ] && [ "$MODE" != "--force" ]; then
  echo "Base introuvable ($DB) : mise à jour annulée, rien à sauvegarder. Vérifiez DATA_DIR dans /etc/constellation.env, ou relancez avec --force." >&2
  exit 1
fi
install -d -m 0700 "$BACKUPS"
check_space "$BACKUPS" "$DB" "$DB-wal"
install -m 0755 "$TMP/$ASSET/constellation" "$BIN.new"
if [ -f "$BIN" ]; then install -m 0755 "$BIN" "$BIN.rollback"; fi

stop_service
if [ -f "$DB" ]; then
  echo "Sauvegarde de la base."
  (umask 077; cp "$DB" "$BACKUP.tmp"; if [ -s "$DB-wal" ]; then cp "$DB-wal" "$BACKUP.tmp-wal"; fi)
  sync
fi
uninterruptible
if [ -f "$BACKUP.tmp" ]; then move_db "$BACKUP.tmp" "$BACKUP"; else rm -f "$BACKUP" "$BACKUP-wal"; fi
if [ -f "$BIN.rollback" ]; then mv -f "$BIN.rollback" "$BIN.previous"; fi
mv -f "$BIN.new" "$BIN"
interruptible
install -m 0755 "$TMP/$ASSET/update.sh" /usr/local/bin/constellation-update
install -m 0644 "$TMP/$ASSET/constellation.service" /etc/systemd/system/constellation.service
for u in constellation-update.service constellation-update.timer; do
  if [ -f "$TMP/$ASSET/$u" ]; then install -m 0644 "$TMP/$ASSET/$u" "/etc/systemd/system/$u"; fi
done
systemctl daemon-reload
start_service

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

# Health check: restore the previous binary and its database if the new one does not answer.
if wait_health "${LATEST#v}" >/dev/null; then
  echo "Constellation mis à jour en ${LATEST#v}."
  show_changes
  exit 0
fi
echo "La nouvelle version ne répond pas : retour à la version précédente." >&2
if [ -f "$BIN.previous" ]; then
  install -m 0755 "$BIN.previous" "$BIN.new"
  stop_service
  uninterruptible
  if [ -f "$BACKUP" ]; then restore_db failed-update 1; fi
  mv -f "$BIN.new" "$BIN"
  start_service
  interruptible
  if NOW="$(wait_health)"; then echo "Constellation $NOW fonctionne de nouveau." >&2
  else echo "La version précédente ne répond pas non plus : journalctl -u constellation" >&2; fi
fi
exit 1
