#!/usr/bin/env bash
# Mesures réelles d'Argonis, comparées aux budgets de tools/perf/budgets.env : taille du
# binaire, démarrage, premières visites, mémoire et CPU au repos de `serve` et de `collect`,
# sur une base de 75 000 constats (tools/perf/seed). Lancé par `make test` et la CI.
#
#   tools/perf/measure.sh [binaire]     sans argument : construit le binaire de release
#
# Le collecteur tourne hors réseau : toutes les sources (OSV, KEV, EPSS, NVD) pointent sur un
# port fermé, un mandataire fermé intercepte le reste, et `unshare -rn` coupe le réseau quand
# le système le permet. La liste des paquets de la machine ne sort jamais.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=budgets.env
. tools/perf/budgets.env

tmp=$(mktemp -d)
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup EXIT

hz=$(getconf CLK_TCK)
failed=0
rows=()

# check <libellé> <valeur> <budget> <unité> ; une valeur qui n'est pas un entier (mesure
# impossible : processus mort, /proc illisible) échoue et s'affiche « ? », jamais « ok ».
check() {
	local verdict=ok value=$2
	if ! [[ $value =~ ^[0-9]+$ ]]; then
		value="?" verdict="ÉCHEC" failed=1
	elif [ "$value" -gt "$3" ]; then
		verdict="ÉCHEC" failed=1
	fi
	printf '%-44s %8s %-3s budget %6s %-3s %s\n' "$1" "$value" "$4" "$3" "$4" "$verdict"
	rows+=("| $1 | $value $4 | $3 $4 | $verdict |")
}
cpu_ms() { awk -v hz="$hz" '{print int(($14+$15)*1000/hz)}' "/proc/$1/stat"; }
anon_mb() { awk '/^Anonymous:/{print int($2/1024)}' "/proc/$1/smaps_rollup"; }
# Horloge monotone (temps depuis le démarrage de la machine, au centième) : date peut reculer
# quand le runner recale son horloge, une mesure a déjà donné -100 ms.
now_ms() { awk '{printf "%d\n", $1 * 1000}' /proc/uptime; }

bin=${1:-}
if [ -z "$bin" ]; then
	bin=$tmp/argonis
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags grpcnotrace -ldflags "-s -w -X main.version=perf" -o "$bin" ./cmd/argonis
fi
check "binaire" "$(( $(stat -c %s "$bin") / 1000000 ))" "$BUDGET_BINARY_MB" Mo

go run ./tools/perf/seed "$tmp/base.db"

# --- serve
# start_serve : lance serve sur une copie neuve de la base, mesure la mise en écoute (listen_ms)
# puis la première page dès l'écoute, sans préchauffage (cold_ms) : le temps qu'un visiteur
# attend après un redémarrage (la page « calcul en cours » ne compte pas : on attend la vraie).
start_serve() {
	cp "$tmp/base.db" "$tmp/serve.db"
	port=$(( 20000 + RANDOM % 20000 ))
	local t0
	t0=$(now_ms)
	ARGONIS_DB=$tmp/serve.db ARGONIS_LISTEN=127.0.0.1:$port "$bin" serve >"$tmp/serve.log" 2>&1 &
	serve=$!
	pids+=("$serve")
	until curl -s -o /dev/null "http://127.0.0.1:$port/healthz"; do
		kill -0 "$serve" 2>/dev/null || { cat "$tmp/serve.log"; exit 1; }
		sleep 0.01
	done
	listen_ms=$(( $(now_ms) - t0 ))
	t0=$(now_ms)
	until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")" = 200 ]; do sleep 0.05; done
	cold_ms=$(( $(now_ms) - t0 ))
}
# Meilleure de trois : sur un runner partagé, un démarrage tombe parfois sur une machine
# occupée (1 027 ms une fois, 183 ms à la relance). Le budget reste celui d'un démarrage ; le
# troisième serve continue pour les mesures suivantes.
best_listen=0 best_cold=0 tries=()
for i in 1 2 3; do
	start_serve
	tries+=("${cold_ms}")
	if [ "$i" = 1 ] || [ "$listen_ms" -lt "$best_listen" ]; then best_listen=$listen_ms; fi
	if [ "$i" = 1 ] || [ "$cold_ms" -lt "$best_cold" ]; then best_cold=$cold_ms; fi
	if [ "$i" -lt 3 ]; then kill "$serve"; wait "$serve" 2>/dev/null || true; fi
done
echo "serve : première page, trois démarrages : ${tries[*]} ms"
check "serve : mise en écoute" "$best_listen" "$BUDGET_SERVE_LISTEN_MS" ms
check "serve : première page après le démarrage" "$best_cold" "$BUDGET_SERVE_COLD_PAGE_MS" ms
sleep 5 # préchauffage de l'instantané et des vues
check "serve : CPU du démarrage (calcul initial)" "$(cpu_ms "$serve")" "$BUDGET_SERVE_START_CPU_MS" ms
slowest=0
for page in / /failles /projets /historique; do
	ms=$(curl -s -o /dev/null -w '%{time_total}' "http://127.0.0.1:$port$page" | awk '{print int($1*1000)}')
	[ "$ms" -gt "$slowest" ] && slowest=$ms
done
check "serve : première visite la plus lente" "$slowest" "$BUDGET_SERVE_FIRST_VISIT_MS" ms
check "serve : mémoire privée après visites" "$(anon_mb "$serve")" "$BUDGET_SERVE_ANON_VISITS_MB" Mo
sleep 10
check "serve : mémoire privée au repos" "$(anon_mb "$serve")" "$BUDGET_SERVE_ANON_IDLE_MB" Mo
c0=$(cpu_ms "$serve")
sleep 20
check "serve : CPU sur 20 s de repos" "$(( $(cpu_ms "$serve") - c0 ))" "$BUDGET_SERVE_IDLE_CPU_MS" ms
kill "$serve"

# --- collect, hors réseau
cp "$tmp/base.db" "$tmp/collect.db"
closed=http://127.0.0.1:9
offline=()
if unshare -rn true 2>/dev/null; then offline=(unshare -rn); fi
env ARGONIS_DB="$tmp/collect.db" HOME="$tmp" \
	ARGONIS_DOCKER=false ARGONIS_KUBERNETES=false ARGONIS_INCUS=false \
	ARGONIS_INTRUSION_INTERVAL=off ARGONIS_SELF_UPDATE=false \
	ARGONIS_OSV_URL=$closed ARGONIS_KEV_URL=$closed ARGONIS_EPSS_URL=$closed ARGONIS_NVD_URL=$closed ARGONIS_EOL_URL=$closed ARGONIS_DEBIAN_TRACKER_URL=$closed ARGONIS_UBUNTU_TRACKER_URL=$closed \
	HTTP_PROXY=$closed HTTPS_PROXY=$closed NO_PROXY= \
	"${offline[@]}" "$bin" collect >"$tmp/collect.log" 2>&1 &
collect=$!
pids+=("$collect")
sleep 5
kill -0 "$collect" 2>/dev/null || { cat "$tmp/collect.log"; exit 1; }
check "collect : mémoire privée au repos" "$(anon_mb "$collect")" "$BUDGET_COLLECT_ANON_MB" Mo
c0=$(cpu_ms "$collect")
sleep 30
check "collect : CPU sur 30 s de repos" "$(( $(cpu_ms "$collect") - c0 ))" "$BUDGET_COLLECT_IDLE_CPU_MS" ms
kill "$collect"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		echo "### Mesures de performance"
		echo
		echo "| Mesure | Valeur | Budget | |"
		echo "|---|---|---|---|"
		printf '%s\n' "${rows[@]}"
	} >>"$GITHUB_STEP_SUMMARY"
fi
if [ "$failed" = 1 ]; then
	echo "Un budget est dépassé : voir tools/perf/budgets.env." >&2
	exit 1
fi
