#!/bin/sh
# Installe ou met à jour Argonis sur cet hôte.
#
#   sudo ./deploy/install.sh ./argonis                      principal (dashboard + collecteur)
#   sudo ./deploy/install.sh ./argonis secondary \
#        --join https://principal:8485 --token argonis1.…   secondaire
#   sudo ./deploy/install.sh ./argonis secondary            mise à jour d'un secondaire déjà enregistré
set -eu

BIN=${1:-./argonis}
[ $# -gt 0 ] && shift
MODE=primary
if [ "${1:-}" = secondary ]; then
	MODE=secondary
	shift
fi
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" -eq 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -x "$BIN" ] || { echo "binaire introuvable : $BIN (lancez d'abord make build)" >&2; exit 1; }

install -m 0755 "$BIN" /usr/local/bin/argonis
install -d -m 0755 /etc/argonis

if [ "$MODE" = secondary ]; then
	# Ni utilisateur dédié ni base : le secondaire tourne en root et n'ouvre aucun port.
	install -d -m 0700 -o root -g root /var/lib/argonis /var/lib/argonis/tmp
	[ -f /etc/argonis/argonis.env ] || install -m 0644 -o root -g root "$HERE/argonis.env" /etc/argonis/argonis.env
	if [ $# -gt 0 ]; then
		set -a; . /etc/argonis/argonis.env; set +a
		/usr/local/bin/argonis secondary join "$@"
	fi
	[ -f /etc/argonis/secondary.env ] || {
		echo "secondaire non enregistré : relancez avec --join <adresse> --token <jeton>" >&2
		exit 1
	}
	install -m 0644 "$HERE/argonis-secondary.service" /etc/systemd/system/argonis-secondary.service
	systemctl daemon-reload
	systemctl enable argonis-secondary.service
	systemctl restart argonis-secondary.service
	echo "Argonis $(/usr/local/bin/argonis version) installé en secondaire."
	echo "Journal : journalctl -u argonis-secondary -f"
	exit 0
fi

# Principal : utilisateur du dashboard
if ! id argonis >/dev/null 2>&1; then
	useradd --system --no-create-home --home-dir /var/lib/argonis --shell /usr/sbin/nologin argonis
fi

# Données : groupe argonis, bit setgid pour que la base créée par root reste partagée.
install -d -m 2770 -o root -g argonis /var/lib/argonis
install -d -m 0700 -o root -g root /var/lib/argonis/tmp

# Configuration (jamais écrasée)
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

echo "Argonis $(/usr/local/bin/argonis version) installé en principal."
echo "Configurez Coolify dans /etc/argonis/collector.env puis : systemctl restart argonis-collector"
echo "Dashboard : $(grep '^ARGONIS_LISTEN=' /etc/argonis/argonis.env | cut -d= -f2)"
echo "Ajouter une machine : activez ARGONIS_INGEST_LISTEN dans /etc/argonis/argonis.env, puis argonis token"
