#!/usr/bin/env bash
# Runs the real systemd unit, with nmap, tcpdump and Docker, to check that its sandbox lets
# everything work. Writes to /etc, /usr/local and /var/lib: only for a throwaway machine (CI).
# Usage, as root: service_test.sh BINARY
set -euo pipefail
cd "$(dirname "$0")/../pi"
[ ! -e /etc/constellation.env ] || { echo "Constellation is installed here: refusing." >&2; exit 1; }
URL=http://127.0.0.1:18399
fail() { echo "FAILED: $*" >&2; journalctl -u constellation --no-pager -n 40 >&2; exit 1; }
api() { # method path [body]
  curl -fsS -b /tmp/jar -c /tmp/jar -X "$1" ${3:+-H 'Content-Type: application/json' -d "$3"} "$URL/api/$2"
}
# Repeats a check for up to 40 s.
until_ok() { local what="$1"; shift; for _ in $(seq 40); do if "$@"; then echo "ok: $what"; return; fi; sleep 1; done; fail "$what"; }

docker run -d --name cst-target alpine:3.22 sleep 600 >/dev/null
IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cst-target)"
runuser -u nobody -- python3 -m http.server 18398 --bind 127.0.0.1 --directory /usr/share >/dev/null 2>&1 &

install -m 0755 "$1" /usr/local/bin/constellation
touch /usr/local/bin/constellation.previous
# Stands for the updater: started by the service, it must not inherit its sandbox.
printf '#!/bin/sh\ngrep CapBnd /proc/self/status >/usr/local/updater-ran\n' >/usr/local/bin/constellation-update
chmod 0755 /usr/local/bin/constellation-update
install -m 0644 constellation.service constellation-update.service constellation-update.timer /etc/systemd/system/
install -d -m 0700 /var/lib/constellation
cat >/etc/constellation.env <<CONF
PORT=18399
BIND_ADDR=127.0.0.1
DATA_DIR=/var/lib/constellation
AUTH_PASSWORD=service-test
SCAN_SUBNETS=$IP/32
TRAFFIC_CAPTURE=true
TRAFFIC_IFACE=any
CONF
systemctl daemon-reload
systemctl start constellation
until_ok "starts" curl -fs -o /dev/null "$URL/api/health"
PID="$(systemctl show constellation -p MainPID --value)"
grep CapBnd "/proc/$PID/status"
[ "$(awk '/CapBnd/ { print $2 }' "/proc/$PID/status")" != "$(awk '/CapBnd/ { print $2 }' /proc/1/status)" ] || fail "no capability removed"
api POST auth/login '{"username":"admin","password":"service-test"}' >/dev/null

listener() { api GET state | jq -e '[.devices[] | select(.id == "self") | .meta.listeners[]? | select(.port == 18398) | .process] | any(. != null and startswith("python"))' >/dev/null; }
container() { api GET state | jq -e 'any(.devices[]; .id == "ctr:cst-target")' >/dev/null; }
capture() { api GET traffic | jq -e '.running and .total.packets > 0' >/dev/null; }
scanned() { api GET 'scans?limit=50' | jq -e --arg t "$1" 'any(.[]; .type == $t and .status == "done")' >/dev/null; }
until_ok "names the program of another user" listener
until_ok "reads Docker" container
until_ok "captures the traffic" capture
until_ok "discovery scan" scanned fast
api POST scans '{"type":"deep"}' >/dev/null || true
until_ok "deep scan" scanned deep
api GET 'scans?limit=50' | jq -e 'all(.[]; .status != "error")' >/dev/null || fail "a scan failed: $(api GET 'scans?limit=50')"

api GET settings | jq -c '.features.traffic_capture = false' >/tmp/settings
api PUT settings "$(cat /tmp/settings)" >/dev/null
no_tcpdump() { ! pgrep -x tcpdump >/dev/null; }
until_ok "stops tcpdump" no_tcpdump

api PUT system/update/auto '{"enabled":true}' >/dev/null
[ "$(systemctl is-enabled constellation-update.timer)" = enabled ] || fail "timer not enabled"
echo "ok: turns the nightly update on"
api POST system/update/apply '{"kind":"rollback"}' >/dev/null
until_ok "starts the updater" test -s /usr/local/updater-ran
[ "$(awk '{ print $2 }' /usr/local/updater-ran)" = "$(awk '/CapBnd/ { print $2 }' /proc/1/status)" ] || fail "the updater inherits the sandbox"
# A database put back by hand, that belongs to another user.
systemctl stop constellation
chown -R nobody /var/lib/constellation
systemctl start constellation
until_ok "starts with the files of another user" curl -fs -o /dev/null "$URL/api/health"
api PUT settings "$(cat /tmp/settings)" >/dev/null || fail "cannot write its database"
echo "ok: writes to it"
systemctl stop constellation
echo "All service tests passed."
