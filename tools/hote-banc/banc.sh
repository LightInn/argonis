#!/usr/bin/env bash
# Banc « hôte à bases » réel dans Docker : un conteneur Debian 12 avec systemd, « db1 », porte de
# vrais paquets PostgreSQL 13 (dépôt PGDG, branche finie), MariaDB, Redis, MongoDB et
# Elasticsearch, à l'écoute sur toutes les interfaces (MongoDB en local), avec et sans authentification,
# une sauvegarde planifiée pour MariaDB. Une adresse publique de documentation (203.0.113.10) est
# posée sur une interface factice de db1 : Argonis voit une machine joignable d'Internet.
# Argonis tourne sur db1 et lit sa racine. Tout porte l'étiquette argonis.banc=hote ; « down » ne
# retire que cela.
#
#   tools/hote-banc/banc.sh up            image, db1, les cinq bases configurées
#   tools/hote-banc/banc.sh argonis       Argonis sur db1 (dashboard 127.0.0.1:8650)
#   tools/hote-banc/banc.sh analyse       demande une analyse complète et attend sa fin
#   tools/hote-banc/banc.sh gestes        les gestes du plan, avec leur commande
#   tools/hote-banc/banc.sh services      les services vus par Argonis sur db1
#   tools/hote-banc/banc.sh etat          ce qui écoute dans db1, et sur quel port
#   tools/hote-banc/banc.sh durcissement retire|remet  Redis, MariaDB, Elasticsearch sans/avec le
#                                         durcissement systemd des paquets (espace de montage à part)
#   tools/hote-banc/banc.sh exec '<commande>'  une commande dans db1, comme root (bash -c)
#   tools/hote-banc/banc.sh status | down
#
# Variables : ARGONIS_BIN (binaire à éprouver, sinon celui de ARGONIS_IMAGE), BANC_DIR (état),
# UI_PORT. Le mot de passe du dashboard est dans $BANC_DIR/ui-password.
set -euo pipefail

ARGONIS_IMAGE=${ARGONIS_IMAGE:-ghcr.io/lightinn/argonis:v0.18.0}
ARGONIS_BIN=${ARGONIS_BIN:-}
BANC_DIR=${BANC_DIR:-${TMPDIR:-/tmp}/argonis-hote-banc}
UI_PORT=${UI_PORT:-8650}

LABEL=argonis.banc=hote
DB=argonis-banc-db-1
IMAGE=argonis-banc/db1:local
PUBLIC=203.0.113.10 # TEST-NET-3 : jamais routée, mais adresse globale pour Argonis

say() { printf '\n== %s\n' "$*"; }
in_db() { docker exec "$DB" bash -c "$1"; }

secret() {
	[ -s "$BANC_DIR/$1" ] || head -c 18 /dev/urandom | base64 | tr -d '/+=' >"$BANC_DIR/$1"
	cat "$BANC_DIR/$1"
}

ui() { curl -s -u "argonis:$(secret ui-password)" -H 'HX-Request: true' -X "$1" "http://127.0.0.1:$UI_PORT$2"; }

text() {
	python3 -I -c '
import sys, html, re
t = sys.stdin.read()
t = re.sub(r"(?s)<(script|style|template|nav|head)[^>]*>.*?</\1>", "", t)
t = re.sub(r"(?i)<(br|/p|/li|/h[1-6]|/tr|/div|/summary|/section|/details|/pre|/dd|/dt)[^>]*>", "\n", t)
t = html.unescape(re.sub(r"<[^>]+>", " ", t))
print("\n".join(" ".join(l.split()) for l in t.splitlines() if l.strip()))'
}

image() {
	docker image inspect "$IMAGE" >/dev/null 2>&1 && return
	local d=$BANC_DIR/image
	mkdir -p "$d"
	cat >"$d/Dockerfile" <<'EOF'
FROM debian:bookworm
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus ca-certificates \
      curl gnupg cron iproute2 procps sqlite3 less vim-tiny \
 && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc | gpg --dearmor -o /usr/share/keyrings/pgdg.gpg \
 && echo 'deb [signed-by=/usr/share/keyrings/pgdg.gpg] http://apt.postgresql.org/pub/repos/apt bookworm-pgdg main' > /etc/apt/sources.list.d/pgdg.list \
 && curl -fsSL https://pgp.mongodb.com/server-8.0.asc | gpg --dearmor -o /usr/share/keyrings/mongodb.gpg \
 && echo 'deb [signed-by=/usr/share/keyrings/mongodb.gpg] http://repo.mongodb.org/apt/debian bookworm/mongodb-org/8.0 main' > /etc/apt/sources.list.d/mongodb.list \
 && curl -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch | gpg --dearmor -o /usr/share/keyrings/elastic.gpg \
 && echo 'deb [signed-by=/usr/share/keyrings/elastic.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main' > /etc/apt/sources.list.d/elastic.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends postgresql-13 mariadb-server redis-server mongodb-org-server mongodb-mongosh elasticsearch \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask getty@tty1.service console-getty.service systemd-logind.service \
 && echo db1 > /etc/hostname
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
	docker build -q --label "$LABEL" -t "$IMAGE" "$d" >/dev/null
}

wait_systemd() {
	for _ in $(seq 60); do
		case $(docker exec "$DB" systemctl is-system-running 2>/dev/null || true) in running | degraded) return ;; esac
		sleep 1
	done
}

cmd_up() {
	mkdir -p "$BANC_DIR"
	chmod 700 "$BANC_DIR"
	secret ui-password >/dev/null
	say "image Debian 12 avec systemd et les cinq bases (paquets des éditeurs)"
	image
	say "db1"
	if ! docker container inspect "$DB" >/dev/null 2>&1; then
		docker run -d --name "$DB" --hostname db1 --label "$LABEL" --privileged --cgroupns=private \
			--tmpfs /run --tmpfs /run/lock -p "127.0.0.1:$UI_PORT:$UI_PORT" "$IMAGE" >/dev/null
	fi
	wait_systemd
	in_db 'command -v sudo >/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo >/dev/null; }'
	in_db "ip link show pub0 >/dev/null 2>&1 || { ip link add pub0 type dummy && ip addr add $PUBLIC/24 dev pub0 && ip link set pub0 up; }"

	say "PostgreSQL 13 : toutes les interfaces, trust pour 0.0.0.0/0 (branche finie, sans mot de passe)"
	in_db "sed -i \"s/^#\\?listen_addresses.*/listen_addresses = '*'/\" /etc/postgresql/13/main/postgresql.conf
		grep -q '0.0.0.0/0' /etc/postgresql/13/main/pg_hba.conf || echo 'host all all 0.0.0.0/0 trust' >> /etc/postgresql/13/main/pg_hba.conf
		systemctl restart postgresql@13-main"

	say "MariaDB : toutes les interfaces, comptes par défaut, sauvegarde quotidienne par cron"
	in_db "sed -i 's/^bind-address.*/bind-address = 0.0.0.0/' /etc/mysql/mariadb.conf.d/50-server.cnf
		systemctl restart mariadb
		mkdir -p /var/backups/mariadb
		printf '%s\n' '30 2 * * * root mysqldump --all-databases --single-transaction | gzip > /var/backups/mariadb/tout-\$(date +\\%F).sql.gz' > /etc/cron.d/sauvegarde-mariadb
		mysqldump --all-databases --single-transaction | gzip > /var/backups/mariadb/tout-\$(date +%F).sql.gz"

	say "Redis : toutes les interfaces, mode protégé coupé, sans mot de passe"
	in_db "sed -i 's/^bind .*/bind 0.0.0.0 -::*/; s/^protected-mode .*/protected-mode no/' /etc/redis/redis.conf
		systemctl restart redis-server"

	say "MongoDB : en local, sans authentification (réglage par défaut)"
	in_db "systemctl enable --now mongod"

	say "Elasticsearch : sécurité coupée, 512 Mo ; le paquet a écrit http.host: 0.0.0.0, gardé"
	in_db "printf -- '-Xms512m\n-Xmx512m\n' > /etc/elasticsearch/jvm.options.d/banc.options
		sed -i 's/^xpack.security.enabled:.*/xpack.security.enabled: false/; s/^#\\?network.host:.*/network.host: 127.0.0.1/; /^cluster.initial_master_nodes/d' /etc/elasticsearch/elasticsearch.yml
		grep -q '^discovery.type' /etc/elasticsearch/elasticsearch.yml || echo 'discovery.type: single-node' >> /etc/elasticsearch/elasticsearch.yml
		systemctl enable --now elasticsearch"
	cmd_etat
}

cmd_etat() {
	in_db "ss -ltnp | awk 'NR>1{print \$4, \$6}' | sed 's/users:((\"\\([^\"]*\\)\".*/\\1/' | sort -u"
}

argonis_bin() {
	if [ -n "$ARGONIS_BIN" ]; then
		cp "$ARGONIS_BIN" "$BANC_DIR/argonis"
		return
	fi
	[ -x "$BANC_DIR/argonis" ] && return
	docker pull -q "$ARGONIS_IMAGE" >/dev/null
	local c
	c=$(docker create --label "$LABEL" "$ARGONIS_IMAGE")
	docker cp "$c:/usr/local/bin/argonis" "$BANC_DIR/argonis" >/dev/null
	docker rm "$c" >/dev/null
}

cmd_argonis() {
	argonis_bin
	docker cp "$BANC_DIR/argonis" "$DB:/usr/local/bin/argonis"
	in_db 'for p in $(pidof argonis); do kill $p; done; mkdir -p /etc/argonis /var/lib/argonis/tmp'
	docker exec -i "$DB" sh -c 'cat > /etc/argonis/argonis.env' <<EOF
ARGONIS_DB=/var/lib/argonis/argonis.db
ARGONIS_TMP_DIR=/var/lib/argonis/tmp
ARGONIS_TLS_DIR=/var/lib/argonis/tls
ARGONIS_NODE_KEY=/var/lib/argonis/node.key
ARGONIS_BUMP_DIR=/var/lib/argonis/repos
ARGONIS_LISTEN=0.0.0.0:$UI_PORT
ARGONIS_DASHBOARD_URL=http://localhost:$UI_PORT
ARGONIS_PASSWORD=$(secret ui-password)
ARGONIS_SCAN_INTERVAL=1h
ARGONIS_SELF_UPDATE=false
ARGONIS_DOCKER=false
EOF
	docker exec -d "$DB" sh -c 'set -a; . /etc/argonis/argonis.env; exec /usr/local/bin/argonis collect >>/var/log/argonis-collect.log 2>&1'
	docker exec -d "$DB" sh -c 'set -a; . /etc/argonis/argonis.env; exec /usr/local/bin/argonis serve >>/var/log/argonis-serve.log 2>&1'
	sleep 3
	docker exec "$DB" pidof argonis >/dev/null && echo "Argonis tourne sur db1 : http://127.0.0.1:$UI_PORT (argonis / $BANC_DIR/ui-password)"
}

cmd_analyse() {
	local n0
	n0=$(docker exec "$DB" grep -c 'analyse terminée' /var/log/argonis-collect.log || true)
	ui POST /scan >/dev/null
	for _ in $(seq 200); do
		[ "$(docker exec "$DB" grep -c 'analyse terminée' /var/log/argonis-collect.log || true)" -gt "$n0" ] && break
		sleep 3
	done
	docker exec "$DB" grep 'analyse terminée' /var/log/argonis-collect.log | tail -1 | cut -c1-240
}

cmd_gestes() { # chaque geste du plan : titre, puis son détail (commande en tête)
	local ids
	ids=$(ui GET /correctifs | grep -oE 'hx-get="/correctifs/geste\?[^"]*"' | sed 's/^hx-get="//; s/"$//; s/&amp;/\&/g' | sort -u)
	for g in $ids; do
		printf '\n---- %s\n' "$(python3 -I -c 'import sys, urllib.parse as u; print(u.unquote(u.parse_qs(u.urlparse(sys.argv[1]).query)["id"][0]))' "$g")"
		ui GET "$g" | text | sed -n '1,14p'
	done
}

cmd_services() {
	ui GET '/targets/db1%2Fhost' | text | sed -n '/Services de la machine/,/^Failles/p' | sed '$d'
}

# Les unités Debian de Redis et MariaDB, et celle d'Elasticsearch, isolent le service
# (ProtectSystem, PrivateTmp…) : systemd lui donne son propre espace de montage.
cmd_durcissement() {
	local d=banc-sans-durcissement.conf
	case ${1:-} in
	retire)
		in_db "for u in redis-server mariadb elasticsearch; do
			mkdir -p /etc/systemd/system/\$u.service.d
			printf '%s\n' '[Service]' PrivateTmp=no PrivateDevices=no ProtectSystem=no ProtectHome=no \
				ProtectKernelTunables=no ProtectKernelModules=no ProtectControlGroups=no ProtectHostname=no \
				ProtectClock=no ProtectKernelLogs=no PrivateMounts=no PrivateUsers=no RestrictNamespaces=no \
				ProtectProc=default ReadWritePaths= ReadOnlyPaths= InaccessiblePaths= NoExecPaths= ExecPaths= \
				ReadWriteDirectories= > /etc/systemd/system/\$u.service.d/$d
		done" ;;
	remet) in_db "rm -f /etc/systemd/system/{redis-server,mariadb,elasticsearch}.service.d/$d" ;;
	*) echo "durcissement retire|remet" >&2; return 2 ;;
	esac
	in_db 'systemctl daemon-reload && systemctl restart redis-server mariadb elasticsearch && sleep 2
		init=$(readlink /proc/1/ns/mnt)
		for s in redis-server mariadbd java; do
			m=$(readlink /proc/$(pidof -s $s)/ns/mnt)
			[ "$m" = "$init" ] && echo "$s : même espace de montage que systemd" || echo "$s : espace de montage à part"
		done'
}

cmd_status() {
	docker ps -a --filter "label=$LABEL" --format '{{.Names}}\t{{.Status}}'
	docker container inspect "$DB" >/dev/null 2>&1 && cmd_etat
}

cmd_down() {
	say "arrêt et retrait de ce qui porte $LABEL"
	ids=$(docker ps -aq --filter "label=$LABEL")
	[ -n "$ids" ] && docker rm -fv $ids >/dev/null
	if [ "${1:-}" = image ]; then
		imgs=$(docker images -q --filter "label=$LABEL")
		[ -n "$imgs" ] && docker rmi $imgs >/dev/null
		echo "fait ; image retirée, l'état reste dans $BANC_DIR"
	else
		echo "fait ; l'image $IMAGE est gardée (« down image » la retire), l'état dans $BANC_DIR"
	fi
}

case ${1:-} in
up | argonis | analyse | gestes | services | etat | status) "cmd_$1" ;;
down) cmd_down "${2:-}" ;;
durcissement) cmd_durcissement "${2:-}" ;;
exec) in_db "${2:?commande}" ;;
*) sed -n '2,20p' "$0"; exit 2 ;;
esac
