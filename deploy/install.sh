#!/bin/sh
# Installe ou met à jour Argonis sur cet hôte.
# Usage : sudo ./deploy/install.sh ./argonis
set -eu

BIN=${1:-./argonis}
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" -eq 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -x "$BIN" ] || { echo "binaire introuvable : $BIN (lancez d'abord make build)" >&2; exit 1; }

# Utilisateur du dashboard
if ! id argonis >/dev/null 2>&1; then
	useradd --system --no-create-home --home-dir /var/lib/argonis --shell /usr/sbin/nologin argonis
fi

# Binaire
install -m 0755 "$BIN" /usr/local/bin/argonis

# Données : groupe argonis, bit setgid pour que la base créée par root reste partagée.
install -d -m 2770 -o root -g argonis /var/lib/argonis
install -d -m 0700 -o root -g root /var/lib/argonis/tmp

# Configuration (jamais écrasée)
install -d -m 0755 /etc/argonis
[ -f /etc/argonis/argonis.env ]   || install -m 0644 -o root -g root    "$HERE/argonis.env"   /etc/argonis/argonis.env
[ -f /etc/argonis/collector.env ] || install -m 0600 -o root -g root    "$HERE/collector.env" /etc/argonis/collector.env
[ -f /etc/argonis/web.env ]       || install -m 0640 -o root -g argonis "$HERE/web.env"       /etc/argonis/web.env

# Services
install -m 0644 "$HERE/argonis-collector.service" /etc/systemd/system/argonis-collector.service
install -m 0644 "$HERE/argonis-web.service"       /etc/systemd/system/argonis-web.service
systemctl daemon-reload
systemctl enable argonis-collector.service argonis-web.service
systemctl restart argonis-collector.service
sleep 2 # le collecteur crée la base avant que le dashboard ne l'ouvre
systemctl restart argonis-web.service

echo "Argonis $(/usr/local/bin/argonis version) installé."
echo "Configurez Coolify dans /etc/argonis/collector.env puis : systemctl restart argonis-collector"
echo "Dashboard : $(grep '^ARGONIS_LISTEN=' /etc/argonis/argonis.env | cut -d= -f2)"
