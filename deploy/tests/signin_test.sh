#!/usr/bin/env bash
# Sign-in across versions, with real binaries: upgrade of an old database, way back, first start,
# and password reset while the service runs. Usage: signin_test.sh OLD_BINARY NEW_BINARY
set -euo pipefail
OLD="$1"; NEW="$2"
T="$(mktemp -d)"; URL=http://127.0.0.1:18399; PID=
trap '[ -z "$PID" ] || kill "$PID" 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAILED: $*" >&2; tail -20 "$T/out" >&2; exit 1; }

start() { # binary data-dir [VAR=value...]
  local bin="$1" dir="$2"; shift 2
  env DATA_DIR="$dir" PORT=18399 BIND_ADDR=127.0.0.1 SCAN_SUBNETS=127.0.0.1/32 "$@" "$bin" >>"$T/out" 2>&1 &
  PID=$!
  for _ in $(seq 50); do curl -fs "$URL/api/health" >/dev/null && return; sleep 0.2; done
  fail "$bin does not start"
}
stop() { kill "$PID"; wait "$PID" || true; PID=; }
login() { # password: prints the HTTP status, keeps the cookie
  curl -s -o /dev/null -w '%{http_code}' -c "$T/jar" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$1\"}" "$URL/api/auth/login"
}
state() { curl -s -o /dev/null -w '%{http_code}' -b "$T/jar" "$URL/api/state"; }
expect() { [ "$2" = "$3" ] || fail "$1: expected $2, got $3"; echo "ok: $1"; }

start "$OLD" "$T/a" AUTH_PASSWORD=old-pass; stop
start "$NEW" "$T/a" AUTH_PASSWORD=old-pass
expect "old database, AUTH_PASSWORD" 200 "$(login old-pass)"
expect "session" 200 "$(state)"

curl -sN -b "$T/jar" "$URL/api/events" >"$T/stream" & STREAM=$!
sleep 1; [ -s "$T/stream" ] || fail "no event stream"
echo reset-from-terminal | "$NEW" reset-password "$T/a" 2>>"$T/out"
expect "session after a reset" 401 "$(state)"
expect "old password after a reset" 401 "$(login old-pass)"
expect "new password after a reset" 200 "$(login reset-from-terminal)"
for _ in $(seq 15); do kill -0 "$STREAM" 2>/dev/null || break; sleep 1; done
! kill -0 "$STREAM" 2>/dev/null || fail "the stream outlives the reset"
echo "ok: stream cut after a reset"
HASH="$(sqlite3 "$T/a/constellation.db" "SELECT json_extract(value,'$.hash') FROM settings WHERE key='auth_password'")"
stop
start "$NEW" "$T/a" AUTH_PASSWORD=old-pass
expect "a restart keeps the reset password" 200 "$(login reset-from-terminal)"; stop
start "$OLD" "$T/a" AUTH_PASSWORD=old-pass
expect "back to the old version" 200 "$(login old-pass)"; stop

start "$OLD" "$T/b" "AUTH_PASSWORD_HASH=$HASH"; stop
start "$NEW" "$T/b" "AUTH_PASSWORD_HASH=$HASH"
expect "old database, AUTH_PASSWORD_HASH" 200 "$(login reset-from-terminal)"; stop

start "$OLD" "$T/c"; stop
start "$NEW" "$T/c" LOG_LEVEL=error
expect "old database without a password" 401 "$(state)"
CODE="$(grep -oE '[A-Z2-9]{4}(-[A-Z2-9]{4}){2}' "$T/out" | tail -1)"
expect "first start" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d "{\"code\":\"$CODE\",\"password\":\"chosen-in-browser\"}" "$URL/api/auth/setup")"
expect "chosen password" 200 "$(login chosen-in-browser)"; stop

! echo x | "$NEW" reset-password "$T/missing" 2>/dev/null || fail "reset without a database"
[ ! -e "$T/missing" ] || fail "reset created a database"
COOKIE="$(awk '/constellation_session/{print $NF}' "$T/jar")"
for secret in old-pass reset-from-terminal chosen-in-browser "$HASH" "$COOKIE"; do
  ! grep -qF -- "$secret" "$T/out" || fail "a secret is in the service output"
done
echo "ok: no secret in the service output"
