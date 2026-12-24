#!/usr/bin/env bash
# Tests deploy/pi/update.sh in a temporary folder: real SQLite files, fake systemctl, curl, df...
# Needs bash, sqlite3 and python3; no root, no systemd, no network. Usage: deploy/tests/update_test.sh
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")/../pi" && pwd)"
SCRIPT="$SCRIPT_DIR/update.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0

# ---- Fake commands. A "binary" is a text file: "<version> <latest schema it knows>".
STUBS="$WORK/stubs"
mkdir "$STUBS"
stub() { { echo '#!/usr/bin/env bash'; cat; } >"$STUBS/$1"; chmod +x "$STUBS/$1"; }
stub id <<<'echo 0'
stub uname <<<'echo x86_64'
stub sleep <<<':'
stub sync <<<':'
stub tcpdump <<<':'
stub sha256sum <<<'cat >/dev/null'
stub flock <<<'[ ! -e "$T/locked" ]'
stub df <<'S'
echo header
echo "disk 0 0 $(cat "$T/free" 2>/dev/null || echo 99999999) 0% /"
S
stub systemctl <<'S'
case "$1" in
  stop) echo stop >>"$T/events"; [ ! -e "$T/fail-stop" ] || exit 1; rm -f "$T/running" ;;
  is-active) [ -e "$T/running" ] ;;
  start)
    echo start >>"$T/events"; touch "$T/running"; rm -f "$T/answers"
    if [ -e "$T/term-on-start" ]; then rm "$T/term-on-start"; kill -TERM "$(cat "$T/pid")"; fi
    read -r version schema <"$T/usr/local/bin/constellation"
    [ "$version" != "$(cat "$T/broken" 2>/dev/null)" ] || exit 0
    # Like the program: refuse a newer schema, else migrate and write.
    have="$(sqlite3 "$DB" 'PRAGMA user_version')"
    [ "$have" -le "$schema" ] || exit 0
    sqlite3 "$DB" "PRAGMA user_version=$schema; INSERT INTO t VALUES ('written by $version')"
    # "mute": migrates and writes, but never answers.
    [ "$version" = "$(cat "$T/mute" 2>/dev/null)" ] || echo "$version" >"$T/answers" ;;
esac
S
stub curl <<'S'
url="${!#}"; out=""
while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
case "$url" in
  */api/health) echo "$url" >>"$T/health-urls"; [ -e "$T/running" ] && [ -e "$T/answers" ] && echo "{\"version\":\"$(cat "$T/answers")\"}" ;;
  */releases/latest) echo "https://github.com/x/y/releases/tag/v2.0.0" ;;
  *.tar.gz) cat "$T/asset.tar.gz" >"$out" ;;
  *SHA256SUMS) echo "0  constellation-linux-amd64.tar.gz" >"$out" ;;
esac
S
# cp and mv: no database may be touched while the service runs.
for c in cp mv ln; do
  stub "$c" <<S
case "\$*" in *.db*)
  [ ! -e "\$T/running" ] || echo "$c \$*" >>"\$T/violations"
  if [ -e "\$T/fail-$c" ]; then exit 1; fi
  if [ -e "\$T/term-on-$c" ]; then rm "\$T/term-on-$c"; kill -TERM "\$(cat "\$T/pid")"; fi ;;
esac
exec $(command -v $c) "\$@"
S
done

# ---- Helpers
sql() { sqlite3 "$1" "$2"; }
rows() { sql "$1" "SELECT group_concat(v, ',') FROM t"; }
version() { cut -d' ' -f1 "$T/usr/local/bin/constellation$1"; }
mode() { python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$1"; }
check() { # description expected actual
  if [ "$2" = "$3" ]; then echo "  ok   $1"; else echo "  FAIL $1: expected [$2], got [$3]"; FAILED=1; fi
}
# setup NAME NEW_SCHEMA: 1.0.0 (schema 1) installed and running, 2.0.0 published.
setup() {
  echo "$1"
  export T="$WORK/$1"
  mkdir -p "$T/usr/local/bin" "$T/etc/systemd/system" "$T/run" "$T/data" "$T/pkg/constellation-linux-amd64"
  export DB="$T/data/constellation.db"
  sql "$DB" "PRAGMA journal_mode=WAL; CREATE TABLE t(v); INSERT INTO t VALUES ('old'); PRAGMA user_version=1" >/dev/null
  chmod 0644 "$DB"
  echo "1.0.0 1" >"$T/usr/local/bin/constellation"
  printf 'DATA_DIR="%s"\n' "$T/data" >"$T/etc/constellation.env"
  touch "$T/etc/systemd/system/constellation-update.timer" "$T/running"
  echo 1.0.0 >"$T/answers"
  sed -e "s#/usr/local#$T/usr/local#g" -e "s#/etc/#$T/etc/#g" -e "s#/run/#$T/run/#g" "$SCRIPT" >"$T/update.sh"
  local pkg="$T/pkg/constellation-linux-amd64"
  echo "2.0.0 $2" >"$pkg/constellation"
  cp "$T/update.sh" "$pkg/update.sh"
  touch "$pkg/constellation.service"
  tar -C "$T/pkg" -czf "$T/asset.tar.gz" constellation-linux-amd64
}
# Runs the updater; stdin is open but silent, so waiting for input would hang.
run() {
  mkfifo "$T/stdin" 2>/dev/null || true
  RC=0
  PATH="$STUBS:$PATH" bash -c 'echo $$ >"$T/pid"; exec bash "$T/update.sh" "$@"' _ "$@" <>"$T/stdin" >"$T/out" 2>&1 || RC=$?
}
common() {
  check "service running" yes "$([ -e "$T/running" ] && echo yes)"
  check "no database touched while it runs" "" "$(cat "$T/violations" 2>/dev/null || true)"
  check "no temporary file left" "" "$(find "$T/data" "$T/usr" -name '*.tmp*' -o -name '*.new' -o -name '*.rollback')"
}
aside() { ls "$T"/data/backups/"$1"-*.db 2>/dev/null | wc -l | tr -d ' '; }

# ---- Update
setup update 2; run
check "exit code" 0 "$RC"
check "new binary" 2.0.0 "$(version '')"
check "backup content" old "$(rows "$T/data/backups/previous.db")"
check "backup schema" 1 "$(sql "$T/data/backups/previous.db" 'PRAGMA user_version')"
check "backup mode" 0o600 "$(mode "$T/data/backups/previous.db")"
check "backup folder mode" 0o700 "$(mode "$T/data/backups")"
common

# ---- Rollback after a migration, without a terminal
sql "$DB" "INSERT INTO t VALUES ('recent')"
touch "$DB-shm"; run --rollback
check "rollback: exit code" 0 "$RC"
check "rollback: binary" 1.0.0 "$(version '')"
check "rollback: database restored" "old,written by 1.0.0" "$(rows "$DB")"
check "rollback: recent database kept" "old,written by 2.0.0,recent" "$(rows "$T"/data/backups/before-rollback-*.db)"
check "rollback: data loss announced" yes "$(grep -q ATTENTION "$T/out" && echo yes)"
common
run --rollback
check "forward again: binary" 2.0.0 "$(version '')"
common

# ---- The nightly update after a rollback
setup skipped-version 2; run; run --rollback
check "marked" 2.0.0 "$(cat "$T/data/backups/skipped-version")"
run --auto
check "nightly: exit code" 0 "$RC"
check "nightly: not reinstalled" 1.0.0 "$(version '')"
run
check "by hand: installed" 2.0.0 "$(version '')"
check "by hand: mark removed" no "$([ -e "$T/data/backups/skipped-version" ] && echo yes || echo no)"
common
echo 1.5.0 >"$T/data/backups/skipped-version"; echo "1.0.0 2" >"$T/usr/local/bin/constellation"; echo 1.0.0 >"$T/answers"; run --auto
check "nightly: a newer version is installed" 2.0.0 "$(version '')"

setup skipped-version-that-was-mute 1; run; rm "$T/answers"
mkdir -p "$T/usr/local/share/doc/constellation"; printf '# Notes\n\n## 2.0.0\n\n## 1.0.0\n' >"$T/usr/local/share/doc/constellation/CHANGELOG.md"
run --rollback
check "marked" 2.0.0 "$(cat "$T/data/backups/skipped-version")"
run --rollback
check "forward again: mark removed" no "$([ -e "$T/data/backups/skipped-version" ] && echo yes || echo no)"

setup rollback-same-schema 1; run; sql "$DB" "INSERT INTO t VALUES ('recent')"; run --rollback
check "exit code" 0 "$RC"
check "binary" 1.0.0 "$(version '')"
check "nothing lost" "old,written by 2.0.0,recent,written by 1.0.0" "$(rows "$DB")"
common

setup rollback-stale-wal 2; run
# A killed service: committed rows only in the WAL.
sqlite3 "$DB" >/dev/null <<Q
PRAGMA wal_autocheckpoint=0;
INSERT INTO t VALUES ('in wal');
.system cat "$DB" > "$T/k.db"; cat "$DB-wal" > "$T/k.db-wal"
Q
cat "$T/k.db" >"$DB"; cat "$T/k.db-wal" >"$DB-wal"; echo junk >"$DB-shm"
rm "$T/running"; echo 1.0.0 >"$T/broken"; run --rollback
check "old binary broken: exit code" 1 "$RC"
check "old binary broken: back to the new one" 2.0.0 "$(version '')"
check "old binary broken: database and WAL are back" "old,written by 2.0.0,in wal,written by 2.0.0" "$(rows "$DB")"
check "old binary broken: backup is back" old "$(rows "$T/data/backups/previous.db")"
common
rm "$T/broken"; run --rollback
check "WAL and shm removed" "old,written by 1.0.0" "$(rows "$DB")"
common

setup rollback-no-backup 2; run; rm "$T"/data/backups/*; run --rollback
check "exit code" 1 "$RC"
check "back to the new binary" 2.0.0 "$(version '')"
check "nothing lost" "old,written by 2.0.0,written by 2.0.0" "$(rows "$DB")"
common

setup rollback-declined 2; run
PATH="$STUBS:$PATH" python3 - "$T/update.sh" >"$T/out" 2>&1 <<'P' || true
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", sys.argv[1], "--rollback"])
out = b""
while True:
    try: data = os.read(fd, 1024)
    except OSError: break
    if not data: break
    out += data
    if b"[o/N]" in data: os.write(fd, b"n\n")
os.waitpid(pid, 0)
print(out.decode())
P
check "asked" yes "$(grep -q 'o/N' "$T/out" && echo yes)"
check "binary unchanged" 2.0.0 "$(version '')"
check "database unchanged" "old,written by 2.0.0,written by 2.0.0" "$(rows "$DB")"
common

setup rollback-unknown-schema 1; run
# Same schema, but the killed service left a WAL.
sqlite3 "$DB" >/dev/null <<Q
PRAGMA wal_autocheckpoint=0;
INSERT INTO t VALUES ('in wal');
.system cat "$DB" > "$T/k.db"; cat "$DB-wal" > "$T/k.db-wal"
Q
cat "$T/k.db" >"$DB"; cat "$T/k.db-wal" >"$DB-wal"; rm -f "$DB-shm"
run --rollback
check "exit code" 0 "$RC"
check "binary" 1.0.0 "$(version '')"
check "nothing lost" "old,written by 2.0.0,in wal,written by 1.0.0" "$(rows "$DB")"
check "no database set aside" 0 "$(aside before-rollback)"
common

setup rollback-three-times 2; run; run --rollback; run --rollback
check "forward: binary" 2.0.0 "$(version '')"
check "forward: database of 1.0.0 saved" 1 "$(sql "$T/data/backups/previous.db" 'PRAGMA user_version')"
run --rollback
check "third: exit code" 0 "$RC"
check "third: binary" 1.0.0 "$(version '')"
check "third: database" 1 "$(sql "$DB" 'PRAGMA user_version')"
common

setup forward-fails-after-migration 2; run; run --rollback
echo 2.0.0 >"$T/mute"; run --rollback
check "exit code" 1 "$RC"
check "working binary back" 1.0.0 "$(version '')"
check "its database back" "old,written by 1.0.0,written by 1.0.0" "$(rows "$DB")"
check "it answers" 1.0.0 "$(cat "$T/answers" 2>/dev/null)"
common

setup failed-attempts-keep-user-data 2; run; sql "$DB" "INSERT INTO t VALUES ('recent')"; run --rollback
echo 2.0.0 >"$T/mute"; run --rollback; run --rollback
check "working binary" 1.0.0 "$(version '')"
check "data set aside by the real rollback kept" yes "$(for f in "$T"/data/backups/before-rollback-*.db; do rows "$f"; done | grep -q recent && echo yes)"
common

setup no-hard-links 2; touch "$T/fail-ln"; echo 2.0.0 >"$T/mute"; run
check "failed update: database back" "old,written by 1.0.0" "$(rows "$DB")"
check "failed update: it answers" 1.0.0 "$(cat "$T/answers" 2>/dev/null)"
common

setup set-aside-fails 2; run; touch "$T/fail-mv" "$T/fail-ln"; run --rollback
check "exit code" 1 "$RC"
check "binary unchanged" 2.0.0 "$(version '')"
check "nothing lost" "old,written by 2.0.0,written by 2.0.0" "$(rows "$DB")"
check "backup still there" old "$(rows "$T/data/backups/previous.db")"
common

setup rollback-disk-full 2; run; run --rollback; echo 100 >"$T/free"; : >"$T/events"; run --rollback
check "refused" 1 "$RC"
check "service never stopped" "" "$(cat "$T/events")"

setup update-mute 2; echo 2.0.0 >"$T/mute"; run
check "exit code" 1 "$RC"
check "old binary back" 1.0.0 "$(version '')"
check "migrated database replaced" "old,written by 1.0.0" "$(rows "$DB")"
check "it answers" 1.0.0 "$(cat "$T/answers" 2>/dev/null)"
common

setup rollback-late-clock 2; run
for i in 1 2; do cat "$DB" >"$T/data/backups/before-rollback-2999010$i-000000.db"; done
run --rollback
check "database of this run kept" yes "$([ -e "$(sed -n "s/^Base d'avant le retour en arrière : //p" "$T/out")" ] && echo yes)"
check "limit" 2 "$(aside before-rollback)"

setup rollback-hangup 2; run
PATH="$STUBS:$PATH" python3 - "$T/update.sh" <<'P'
import os, pty, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", sys.argv[1], "--rollback"])
out = b""
while b"[o/N]" not in out: out += os.read(fd, 1024)
os.close(fd)  # The SSH connection drops.
os.waitpid(pid, 0)
P
check "binary unchanged" 2.0.0 "$(version '')"
common

setup same-version 2; run; echo 3.0.0 >"$T/answers"; run
check "exit code" 0 "$RC"
check "previous binary kept" 1.0.0 "$(version .previous)"
check "its database kept" 1 "$(sql "$T/data/backups/previous.db" 'PRAGMA user_version')"
echo 2.0.0 >"$T/broken"; run --force
check "broken: exit code" 1 "$RC"
check "broken: previous binary kept" 1.0.0 "$(version .previous)"
run --rollback
check "rollback still works" 1.0.0 "$(version '')"
common

setup stale-temporary-wal 2; mkdir "$T/data/backups"; echo junk >"$T/data/backups/previous.db.tmp-wal"; run
check "exit code" 0 "$RC"
check "no foreign WAL" no "$([ -e "$T/data/backups/previous.db-wal" ] && echo yes || echo no)"
common

# ---- Failed update
setup update-broken 2; echo 2.0.0 >"$T/broken"
echo old >"$T/etc/systemd/system/constellation.service"; echo old >"$T/usr/local/bin/constellation-update"; run
check "old unit back" old "$(cat "$T/etc/systemd/system/constellation.service")"
check "old updater back" old "$(cat "$T/usr/local/bin/constellation-update")"
check "exit code" 1 "$RC"
check "old binary back" 1.0.0 "$(version '')"
check "old database back" "old,written by 1.0.0" "$(rows "$DB")"
check "failed database kept" 1 "$(aside failed-update)"
common
for i in 1 2 3; do
  "$(command -v mv)" "$T"/data/backups/failed-update-*.db "$T/data/backups/failed-update-2000010$i-000000.db"; run
done
check "failed databases limited" 1 "$(aside failed-update)"

setup update-broken-at-night 2; echo 2.0.0 >"$T/broken"; run --auto
check "old binary back" 1.0.0 "$(version '')"
: >"$T/events"; run --auto
check "next night: exit code" 0 "$RC"
check "next night: service not stopped" "" "$(cat "$T/events")"
common

for c in TERM-during-check install-fails-after-swap; do
  setup "broken-$c" 2; echo 2.0.0 >"$T/broken"
  case "$c" in TERM*) touch "$T/term-on-start" ;; *) rm "$T/pkg/constellation-linux-amd64/constellation.service"; tar -C "$T/pkg" -czf "$T/asset.tar.gz" constellation-linux-amd64 ;; esac
  run
  check "exit code" 1 "$RC"
  check "old binary back" 1.0.0 "$(version '')"
  check "old database back" "old,written by 1.0.0" "$(rows "$DB")"
  common
done

setup rollback-limit 2; run
for i in 1 2 3; do cat "$DB" >"$T/data/backups/before-rollback-2000010$i-000000.db"; done
run --rollback
check "kept databases limited" 2 "$(aside before-rollback)"

# ---- Refused or interrupted updates
refused() { # description
  check "$1: exit code" yes "$([ "$RC" -ne 0 ] && echo yes)"
  check "$1: binary unchanged" 1.0.0 "$(version '')"
  common
}
setup stop-fails 2; touch "$T/fail-stop"; run; refused "stop fails"
setup copy-fails 2; touch "$T/fail-cp"; run; refused "copy fails"
check "no backup kept" no "$([ -e "$T/data/backups/previous.db" ] && echo yes || echo no)"
setup disk-full 2; echo 100 >"$T/free"; run; refused "disk full"
check "service never stopped" "" "$(cat "$T/events" 2>/dev/null || true)"
setup locked 2; touch "$T/locked"; run; refused "already running"
setup no-database 2; rm "$DB"*; run; refused "no database"
setup interrupted 2; touch "$T/term-on-cp"; run; refused "SIGTERM after the stop"
check "exit code" 143 "$RC"
check "started again" "stop start" "$(tr '\n' ' ' <"$T/events" | sed 's/ $//')"

# ---- Health check address, in the updater and in the Dockerfile
stub wget <<<'echo "${!#}"'
HEALTHCHECK="$(awk '/^HEALTHCHECK/ { on = 1 } /^ENTRYPOINT/ { on = 0 } on' "$SCRIPT_DIR/../../Dockerfile" | sed -n '/ CMD /,$p' | sed 's/^ *CMD //')"
while read -r bind port url; do
  [ "$bind" != unset ] || bind=""
  setup "health-$bind-$port" 2
  printf 'BIND_ADDR=%s\nPORT=%s\n' "$bind" "$port" >>"$T/etc/constellation.env"
  run
  check "updater: exit code" 0 "$RC"
  check "updater: address" "http://$url/api/health" "$(sort -u "$T/health-urls")"
  check "Dockerfile: address" "http://$url/api/health" "$(PATH="$STUBS:$PATH" BIND_ADDR="$bind" PORT="$port" sh -c "$HEALTHCHECK")"
done <<'L'
unset 8080 127.0.0.1:8080
0.0.0.0 9000 127.0.0.1:9000
127.0.0.1 8080 127.0.0.1:8080
192.168.1.20 9000 192.168.1.20:9000
:: 8080 [::1]:8080
::1 8080 [::1]:8080
fd00::20 9000 [fd00::20]:9000
L

[ "$FAILED" = 0 ] && echo "All updater tests passed."
exit "$FAILED"
