#!/usr/bin/env bash
# Removes the Constellation service. Data in /var/lib/constellation is kept unless --purge.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "Lancez ce script avec sudo." >&2; exit 1; fi
systemctl disable --now constellation-update.timer constellation 2>/dev/null || true
rm -f /etc/systemd/system/constellation.service /etc/systemd/system/constellation-update.service /etc/systemd/system/constellation-update.timer /usr/local/bin/constellation.previous /usr/local/bin/constellation /usr/local/bin/constellation-update
systemctl daemon-reload
if [ "${1:-}" = "--purge" ]; then rm -rf /var/lib/constellation /etc/constellation.env; fi
echo "Constellation désinstallé."
