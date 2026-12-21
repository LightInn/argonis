#!/usr/bin/env bash
# Banc k3s réel dans Docker : un serveur et deux agents rancher/k3s, un registre privé avec mot
# de passe, Argonis installé en service sur le nœud serveur, puis le chart dans le cluster.
# Tout ce que le banc crée porte l'étiquette argonis.banc=k3s ; « down » ne retire que cela.
#
#   tools/k3s-banc/banc.sh up                  réseau, registre, 3 nœuds, deux images privées et leurs pods
#   tools/k3s-banc/banc.sh noeud               Argonis v0.17 en service sur srv-1 (dashboard 127.0.0.1:8610)
#   tools/k3s-banc/banc.sh registries          identifiants dans registries.yaml de chaque nœud, k3s relancé
#   tools/k3s-banc/banc.sh chart               le chart dans le cluster, sans rbac.pullSecrets (127.0.0.1:8611)
#   tools/k3s-banc/banc.sh pullsecrets [relance]  le chart avec rbac.pullSecrets=[boutique/regcred]
#   tools/k3s-banc/banc.sh secondaire          srv-1 devient secondaire du chart (schéma de la doc)
#   tools/k3s-banc/banc.sh analyse [noeud|chart]  demande une analyse complète et attend sa fin
#   tools/k3s-banc/banc.sh status | kubectl … | down
#
# Variables : K3S_IMAGE, ARGONIS_IMAGE, BANC_DIR (état : mots de passe, binaire, journaux),
# REG_PORT, UI_NOEUD, UI_CHART. Le mot de passe du dashboard est dans $BANC_DIR/ui-password.
set -euo pipefail

K3S_IMAGE=${K3S_IMAGE:-rancher/k3s:v1.35.0-k3s1}
ARGONIS_IMAGE=${ARGONIS_IMAGE:-ghcr.io/lightinn/argonis:v0.17.0}
BANC_DIR=${BANC_DIR:-${TMPDIR:-/tmp}/argonis-k3s-banc}
REG_PORT=${REG_PORT:-8618}
UI_NOEUD=${UI_NOEUD:-8610}
UI_CHART=${UI_CHART:-8611}

LABEL=argonis.banc=k3s
P=argonis-banc                       # préfixe de tout ce que le banc crée
NET=$P-k3s
SUBNET=172.29.77.0/24
REG_IP=172.29.77.10                  # adresse privée (RFC 1918) : le registre est servi en http
REG=$REG_IP:5000
NODES=(srv-1 agent-1 agent-2)
declare -A IP=([srv-1]=172.29.77.11 [agent-1]=172.29.77.12 [agent-2]=172.29.77.13)
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

say() { printf '\n== %s\n' "$*"; }
ctr() { echo "$P-$1"; }
kc() { docker exec -i "$(ctr srv-1)" kubectl "$@"; }
exists() { docker container inspect "$1" >/dev/null 2>&1; }

secret() { # secret <fichier> : un mot de passe tiré une fois, gardé dans l'état
	[ -s "$BANC_DIR/$1" ] || head -c 18 /dev/urandom | base64 | tr -d '/+=' >"$BANC_DIR/$1"
	cat "$BANC_DIR/$1"
}

htpasswd_bcrypt() { # htpasswd_bcrypt <compte> <mot de passe> : ligne htpasswd (bcrypt, seul format du registre)
	local d=$BANC_DIR/htpasswd-go
	mkdir -p "$d"
	cat >"$d/main.go" <<'EOF'
package main

import (
	"fmt"
	"os"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	h, err := bcrypt.GenerateFromPassword([]byte(os.Args[2]), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s:%s\n", os.Args[1], h)
}
EOF
	printf 'module htpasswd\n\ngo 1.24\n\nrequire golang.org/x/crypto v0.58.0\n' >"$d/go.mod"
	(cd "$d" && GOFLAGS=-mod=mod go run . "$1" "$2")
}

registries_yaml() { # registries_yaml <avec|sans> : miroir http, et les identifiants si « avec »
	cat <<EOF
mirrors:
  "$REG":
    endpoint:
      - "http://$REG"
EOF
	if [ "$1" = avec ]; then
		cat <<EOF
configs:
  "$REG":
    auth:
      username: "banc"
      password: "$(secret registry-password)"
EOF
	fi
}

wait_nodes() {
	say "attente des 3 nœuds Ready"
	for _ in $(seq 120); do
		n=$(kc get nodes --no-headers 2>/dev/null | awk '$2=="Ready"' | wc -l || true)
		[ "$n" -ge 3 ] && { kc get nodes -o wide; return; }
		sleep 2
	done
	kc get nodes || true
	echo "les nœuds ne sont pas prêts" >&2
	return 1
}

push_image() { # push_image <image publique> <dépôt:tag dans le registre>
	docker pull -q "$1" >/dev/null
	docker tag "$1" "127.0.0.1:$REG_PORT/$2"
	DOCKER_CONFIG=$BANC_DIR/docker docker push -q "127.0.0.1:$REG_PORT/$2" >/dev/null
	docker rmi "127.0.0.1:$REG_PORT/$2" >/dev/null
}

cmd_up() {
	mkdir -p "$BANC_DIR/docker" "$BANC_DIR/registry"
	chmod 700 "$BANC_DIR"
	local regpw k3stoken
	regpw=$(secret registry-password)
	k3stoken=$(secret k3s-token)
	secret ui-password >/dev/null

	say "réseau $NET ($SUBNET)"
	docker network inspect "$NET" >/dev/null 2>&1 ||
		docker network create --label "$LABEL" --subnet "$SUBNET" "$NET" >/dev/null

	say "registre privé $REG (compte banc), publié sur 127.0.0.1:$REG_PORT pour pousser"
	[ -s "$BANC_DIR/registry/htpasswd" ] || htpasswd_bcrypt banc "$regpw" >"$BANC_DIR/registry/htpasswd"
	docker volume create --label "$LABEL" "$P-registre" >/dev/null
	exists "$(ctr registre)" || docker run -d --name "$(ctr registre)" --label "$LABEL" --network "$NET" --ip "$REG_IP" \
		-p "127.0.0.1:$REG_PORT:5000" -v "$P-registre:/var/lib/registry" \
		-v "$BANC_DIR/registry:/auth:ro" -e REGISTRY_AUTH=htpasswd -e REGISTRY_AUTH_HTPASSWD_REALM=banc \
		-e REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd registry:2 >/dev/null
	sleep 2
	DOCKER_CONFIG=$BANC_DIR/docker docker login -u banc --password-stdin "127.0.0.1:$REG_PORT" <<<"$regpw" >/dev/null
	say "images privées : boutique/web (alpine 3.18.0) et boutique/api (alpine 3.19.0)"
	push_image alpine:3.18.0 boutique/web:1.0
	push_image alpine:3.19.0 boutique/api:1.0
	[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$REG_PORT/v2/")" = 401 ] && echo "le registre refuse sans identifiant (401)"

	for n in "${NODES[@]}"; do
		mkdir -p "$BANC_DIR/$n"
		[ -s "$BANC_DIR/$n/registries.yaml" ] || registries_yaml sans >"$BANC_DIR/$n/registries.yaml"
		docker volume create --label "$LABEL" "$P-$n" >/dev/null
		docker volume create --label "$LABEL" "$P-$n-id" >/dev/null # mot de passe du nœud : survit à la recréation
	done
	# Lancés sous les noms k3s-server et k3s-agent (liens du binaire multi-appel), comme sur un
	# nœud installé par get.k3s.io : c'est ce nom de processus qui fait reconnaître le service k3s.
	docker volume create --label "$LABEL" "$P-argonis" >/dev/null
	say "k3s : srv-1 ($K3S_IMAGE)"
	exists "$(ctr srv-1)" || docker run -d --name "$(ctr srv-1)" --hostname srv-1 --label "$LABEL" --privileged \
		--network "$NET" --ip "${IP[srv-1]}" --tmpfs /run --tmpfs /var/run \
		-p "127.0.0.1:$UI_NOEUD:$UI_NOEUD" -p "127.0.0.1:$UI_CHART:$UI_CHART" \
		-v "$P-srv-1:/var/lib/rancher/k3s" -v "$BANC_DIR/srv-1/registries.yaml:/etc/rancher/k3s/registries.yaml" \
		-v "$P-srv-1-id:/etc/rancher/node" -v "$P-argonis:/var/lib/argonis" -e K3S_TOKEN="$k3stoken" -e K3S_KUBECONFIG_MODE=600 \
		--entrypoint /bin/k3s-server "$K3S_IMAGE" server --node-name srv-1 >/dev/null
	for n in agent-1 agent-2; do
		say "k3s : $n"
		exists "$(ctr "$n")" || docker run -d --name "$(ctr "$n")" --hostname "$n" --label "$LABEL" --privileged \
			--network "$NET" --ip "${IP[$n]}" --tmpfs /run --tmpfs /var/run \
			-v "$P-$n:/var/lib/rancher/k3s" -v "$BANC_DIR/$n/registries.yaml:/etc/rancher/k3s/registries.yaml" \
			-v "$P-$n-id:/etc/rancher/node" -e K3S_TOKEN="$k3stoken" -e K3S_URL="https://${IP[srv-1]}:6443" \
			--entrypoint /bin/k3s-agent "$K3S_IMAGE" agent --node-name "$n" >/dev/null
	done
	wait_nodes

	say "charges de travail privées : boutique/web sur srv-1 (sans secret), boutique/api sur agent-1 (imagePullSecrets regcred)"
	kc create namespace boutique --dry-run=client -o yaml | kc apply -f - >/dev/null
	kc -n boutique create secret docker-registry regcred --docker-server="$REG" \
		--docker-username=banc --docker-password="$regpw" --dry-run=client -o yaml | kc apply -f - >/dev/null
	docker exec -i "$(ctr srv-1)" kubectl apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: boutique}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      nodeSelector: {kubernetes.io/hostname: srv-1}
      containers:
        - {name: web, image: "$REG/boutique/web:1.0", command: [sleep, infinity]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: boutique}
spec:
  selector: {matchLabels: {app: api}}
  template:
    metadata: {labels: {app: api}}
    spec:
      nodeSelector: {kubernetes.io/hostname: agent-1}
      imagePullSecrets: [{name: regcred}]
      containers:
        - {name: api, image: "$REG/boutique/api:1.0", command: [sleep, infinity]}
EOF
	cmd_status
}

argonis_bin() { # le binaire publié, tiré de l'image officielle
	[ -x "$BANC_DIR/argonis" ] && return
	docker pull -q "$ARGONIS_IMAGE" >/dev/null
	local c
	c=$(docker create --label "$LABEL" "$ARGONIS_IMAGE")
	docker cp "$c:/usr/local/bin/argonis" "$BANC_DIR/argonis" >/dev/null
	docker rm "$c" >/dev/null
}

start_noeud() { # (re)lance collect et serve dans srv-1, comme les unités systemd
	local c
	c=$(ctr srv-1)
	docker exec "$c" sh -c 'for p in $(pidof argonis); do kill $p; done; true'
	docker exec "$c" mkdir -p /var/lib/argonis/tmp /etc/argonis
	docker exec -i "$c" sh -c 'cat > /etc/argonis/argonis.env' <<EOF
ARGONIS_DB=/var/lib/argonis/argonis.db
ARGONIS_TMP_DIR=/var/lib/argonis/tmp
ARGONIS_TLS_DIR=/var/lib/argonis/tls
ARGONIS_NODE_KEY=/var/lib/argonis/node.key
ARGONIS_BUMP_DIR=/var/lib/argonis/repos
ARGONIS_LISTEN=0.0.0.0:$UI_NOEUD
ARGONIS_DASHBOARD_URL=http://localhost:$UI_NOEUD
ARGONIS_PASSWORD=$(secret ui-password)
ARGONIS_CLUSTER_NAME=banc
ARGONIS_SCAN_INTERVAL=5m
EOF
	docker exec -d "$c" sh -c 'set -a; . /etc/argonis/argonis.env; exec /usr/local/bin/argonis collect >>/var/log/argonis-collect.log 2>&1'
	docker exec -d "$c" sh -c 'set -a; . /etc/argonis/argonis.env; exec /usr/local/bin/argonis serve >>/var/log/argonis-serve.log 2>&1'
	sleep 3
	docker exec "$c" pidof argonis >/dev/null && echo "Argonis tourne sur srv-1 : http://127.0.0.1:$UI_NOEUD (argonis / $BANC_DIR/ui-password)"
}

cmd_noeud() {
	argonis_bin
	docker exec "$(ctr srv-1)" mkdir -p /usr/local/bin
	docker cp "$BANC_DIR/argonis" "$(ctr srv-1):/usr/local/bin/argonis"
	start_noeud
}

cmd_registries() {
	say "identifiants du registre dans registries.yaml de chaque nœud, puis k3s relancé"
	for n in "${NODES[@]}"; do registries_yaml avec >"$BANC_DIR/$n/registries.yaml"; done
	for n in "${NODES[@]}"; do docker restart "$(ctr "$n")" >/dev/null; done
	wait_nodes
	if docker exec "$(ctr srv-1)" test -x /usr/local/bin/argonis; then start_noeud; fi
	kc -n boutique rollout restart deployment web >/dev/null
	sleep 10
	kc -n boutique get pods -o wide
}

chart_values() { # chart_values <pullSecrets YAML> [adresse du lien des secondaires]
	cat <<EOF
clusterName: banc
image: {tag: "${ARGONIS_IMAGE##*:}"}
scanInterval: 5m
auth: {password: "$(secret ui-password)"}
rbac: {pullSecrets: $1}
EOF
	if [ -n "${2:-}" ]; then
		echo "secondaries: {enabled: true, publicURL: \"$2\"}"
	fi
}

apply_chart() { # apply_chart <pullSecrets YAML> [lien] : le chart du dépôt, par le contrôleur Helm de k3s
	local tgz values
	tgz=$(tar -C "$ROOT/deploy/helm" -czf - argonis | base64 -w0)
	values=$(chart_values "$1" "${2:-}" | sed 's/^/    /')
	docker exec -i "$(ctr srv-1)" kubectl apply -f - >/dev/null <<EOF
apiVersion: helm.cattle.io/v1
kind: HelmChart
metadata: {name: argonis, namespace: kube-system}
spec:
  targetNamespace: argonis
  createNamespace: true
  chartContent: $tgz
  valuesContent: |-
$values
EOF
	say "attente du pod argonis"
	for _ in $(seq 90); do
		kc -n argonis get pods 2>/dev/null | grep -q '2/2 *Running' && break
		sleep 3
	done
	kc -n argonis get pods -o wide || true
	forward_chart
	echo "Argonis du chart : http://127.0.0.1:$UI_CHART (argonis / $BANC_DIR/ui-password)"
}

forward_chart() { # le dashboard du chart publié sur 127.0.0.1:$UI_CHART (à refaire quand le pod change)
	docker exec "$(ctr srv-1)" sh -c 'for p in $(pidof kubectl); do kill $p; done; true'
	sleep 1
	docker exec -d "$(ctr srv-1)" kubectl -n argonis port-forward --address 0.0.0.0 svc/argonis "$UI_CHART:8484"
	sleep 2
}

cmd_chart() { apply_chart '[]'; }

# rbac.pullSecrets ne crée qu'un Role : le pod n'est pas relancé. En v0.17.0, un secret refusé une
# fois reste en cache jusqu'au redémarrage du collecteur : « relance » le fait, pour comparer.
cmd_pullsecrets() {
	apply_chart '[boutique/regcred]'
	if [ "${1:-}" = relance ]; then
		kc -n argonis rollout restart deploy/argonis >/dev/null
		kc -n argonis rollout status deploy/argonis --timeout=180s
		forward_chart
	fi
}

# Le schéma de la doc : le chart en principal (réception des secondaires ouverte) et Argonis en
# secondaire sur srv-1, qui lui envoie ses paquets, son k3s et la liste des nœuds.
cmd_secondaire() {
	local ip url token c
	c=$(ctr srv-1)
	ip=$(kc -n argonis get svc argonis -o jsonpath='{.spec.clusterIP}')
	url="https://$ip:8485"
	apply_chart '[boutique/regcred]' "$url"
	kc -n argonis rollout status deploy/argonis --timeout=180s
	forward_chart
	token=$(curl -s -u "argonis:$(secret ui-password)" -H 'HX-Request: true' -X POST "http://127.0.0.1:$UI_CHART/nodes/token" |
		grep -o 'argonis1\.[A-Za-z0-9._~-]*' | head -1)
	[ -n "$token" ] || { echo "pas de jeton d'ajout" >&2; return 1; }
	argonis_bin
	docker exec "$c" mkdir -p /usr/local/bin /var/lib/argonis /etc/argonis
	docker cp "$BANC_DIR/argonis" "$c:/usr/local/bin/argonis"
	docker exec "$c" sh -c 'for p in $(pidof argonis); do kill $p; done; true'
	docker exec "$c" sh -c "ARGONIS_NODE_KEY=/var/lib/argonis/secondary.key /usr/local/bin/argonis secondary join --token '$token' --join '$url' --name srv-1 --config /etc/argonis/secondary.env"
	docker exec -d "$c" sh -c 'set -a; . /etc/argonis/secondary.env; ARGONIS_NODE_KEY=/var/lib/argonis/secondary.key ARGONIS_CLUSTER_NAME=banc exec /usr/local/bin/argonis secondary run >>/var/log/argonis-secondary.log 2>&1'
	sleep 5
	docker exec "$c" tail -n 3 /var/log/argonis-secondary.log
}

cmd_analyse() { # analyse [noeud|chart] : une analyse complète, attendue jusqu'à sa fin
	local where=${1:-noeud}
	if [ "$where" = noeud ]; then
		local c n0
		c=$(ctr srv-1)
		n0=$(docker exec "$c" grep -c 'analyse terminée' /var/log/argonis-collect.log || true)
		curl -s -o /dev/null -u "argonis:$(secret ui-password)" -H 'HX-Request: true' -X POST "http://127.0.0.1:$UI_NOEUD/scan" || true
		for _ in $(seq 120); do
			[ "$(docker exec "$c" grep -c 'analyse terminée' /var/log/argonis-collect.log || true)" -gt "$n0" ] && break
			sleep 3
		done
		docker exec "$c" grep 'analyse terminée' /var/log/argonis-collect.log | tail -1
	else
		local n0
		n0=$(kc -n argonis logs deploy/argonis -c collector 2>/dev/null | grep -c 'analyse terminée' || true)
		forward_chart
		curl -s -o /dev/null -u "argonis:$(secret ui-password)" -H 'HX-Request: true' -X POST "http://127.0.0.1:$UI_CHART/scan" || true
		for _ in $(seq 120); do
			[ "$(kc -n argonis logs deploy/argonis -c collector 2>/dev/null | grep -c 'analyse terminée' || true)" -gt "$n0" ] && break
			sleep 3
		done
		kc -n argonis logs deploy/argonis -c collector | grep 'analyse terminée' | tail -1
	fi
}

cmd_status() {
	say "conteneurs du banc"
	docker ps -a --filter "label=$LABEL" --format '{{.Names}}\t{{.Status}}'
	if docker ps -q --filter "name=^$(ctr srv-1)$" | grep -q .; then
		kc get nodes 2>/dev/null || true
		kc get pods -A -o wide 2>/dev/null | grep -v '^NAMESPACE' | awk '{print $1"/"$2, $4, $8}' || true
	fi
}

cmd_down() {
	say "arrêt et retrait de ce qui porte $LABEL"
	ids=$(docker ps -aq --filter "label=$LABEL")
	[ -n "$ids" ] && docker rm -fv $ids >/dev/null
	vols=$(docker volume ls -q --filter "label=$LABEL")
	[ -n "$vols" ] && docker volume rm $vols >/dev/null
	nets=$(docker network ls -q --filter "label=$LABEL")
	[ -n "$nets" ] && docker network rm $nets >/dev/null
	docker ps -a --filter "label=$LABEL" -q | grep -q . && echo "il reste des conteneurs" >&2
	echo "fait ; l'état ($BANC_DIR) est gardé : rm -r \"$BANC_DIR\" pour repartir de zéro"
}

case ${1:-} in
up | noeud | registries | chart | secondaire | status | down) "cmd_$1" ;;
pullsecrets) cmd_pullsecrets "${2:-}" ;;
analyse) cmd_analyse "${2:-noeud}" ;;
kubectl) shift; kc "$@" ;;
*) sed -n '2,15p' "$0"; exit 2 ;;
esac
