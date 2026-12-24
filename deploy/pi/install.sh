#!/usr/bin/env bash
# Installs Constellation as a systemd service on Raspberry Pi OS / Debian (arm64).
# Usage: sudo ./install.sh        (run from the extracted folder)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then echo "Lancez ce script avec sudo." >&2; exit 1; fi
if [ "$(uname -m)" != "aarch64" ]; then
  echo "Ce binaire est pour arm64 (aarch64). Système détecté : $(uname -m)." >&2
  echo "Sur Raspberry Pi OS 32 bits, installez la version 64 bits." >&2
  exit 1
fi
cd "$(dirname "$0")"

echo "→ Dépendances (nmap, iproute2, tcpdump)"
if ! command -v nmap >/dev/null || ! command -v ip >/dev/null || ! command -v tcpdump >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq nmap iproute2 tcpdump
fi

echo "→ Binaire : /usr/local/bin/constellation"
install -m 0755 constellation /usr/local/bin/constellation
install -m 0755 update.sh /usr/local/bin/constellation-update

echo "→ Données : /var/lib/constellation"
install -d -m 0700 /var/lib/constellation

if [ ! -f /etc/constellation.env ]; then
  echo "→ Configuration : /etc/constellation.env (nouveau mot de passe généré)"
  PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20)"
  umask 077
  cat > /etc/constellation.env <<CONF
# Constellation — configuration (lue au démarrage du service).
PORT=8080
DATA_DIR=/var/lib/constellation
AUTH_USERNAME=admin
AUTH_PASSWORD=${PASS}
# Sous-réseaux à scanner, séparés par des virgules (vide = détection automatique).
SCAN_SUBNETS=
# Mettre DEMO=true pour un réseau simulé (aucun scan réel).
DEMO=false
# Dépôt GitHub utilisé par « sudo constellation-update ».
UPDATE_REPO=raptor12-sudo/constellation-
# Mise à jour automatique chaque nuit (false pour la désactiver).
AUTO_UPDATE=true
# Contrôleur Omada (logiciel 5.1+ ou OC200/OC300), facultatif. Créez un compte en lecture
# seule (rôle « Viewer ») dans le contrôleur. Ex. OMADA_URL=https://192.168.1.10:8043
OMADA_URL=
OMADA_USERNAME=
OMADA_PASSWORD=
# true : le certificat auto-signé du contrôleur est retenu à la première connexion, puis seul
# celui-là est accepté. false : certificat d'une autorité reconnue exigé.
OMADA_INSECURE_TLS=true
LOG_LEVEL=info
CONF
  NEW_PASS="$PASS"
else
  echo "→ Configuration existante conservée : /etc/constellation.env"
  NEW_PASS=""
fi

echo "→ Service systemd"
install -m 0644 constellation.service /etc/systemd/system/constellation.service
install -m 0644 constellation-update.service /etc/systemd/system/constellation-update.service
install -m 0644 constellation-update.timer /etc/systemd/system/constellation-update.timer
systemctl daemon-reload
systemctl enable --now constellation
if ! grep -q '^AUTO_UPDATE=false' /etc/constellation.env; then
  systemctl enable --now constellation-update.timer
  echo "→ Mise à jour automatique : chaque nuit (AUTO_UPDATE=false dans /etc/constellation.env pour l'arrêter)"
fi
systemctl restart constellation
sleep 2
systemctl --no-pager --lines=0 status constellation || true

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "Constellation est lancé : http://${IP:-<ip-du-pi>}:8080"
if [ -n "$NEW_PASS" ]; then
  echo "Identifiant : admin"
  echo "Mot de passe : $NEW_PASS   (à changer dans Réglages, Compte et accès)"
fi
echo "Journal du service : journalctl -u constellation -f"
echo "Mise à jour       : automatique chaque nuit, ou sudo constellation-update"
