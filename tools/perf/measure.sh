#!/usr/bin/env bash
# Mesures réelles d'Argonis, comparées aux budgets de tools/perf/budgets.env : taille du
# binaire, démarrage, premières visites, mémoire et CPU au repos de `serve` et de `collect`,
# sur une base de 75 000 constats (tools/perf/seed), puis le CPU et la mémoire des tours du
# collecteur sur le parc du banc des verrous (tools/perf/locks, trois secondaires : environ
# 320 cibles, 44 000 constats). Lancé par `make test` et la CI.
#
#   tools/perf/measure.sh [binaire]     sans argument : construit le binaire de release
#
# Le collecteur tourne hors réseau : toutes les sources (OSV, KEV, EPSS, NVD) pointent sur un
# port fermé, un mandataire fermé intercepte le reste, et `unshare -rn` coupe le réseau quand
# le système le permet. La liste des paquets de la machine ne sort jamais. Pour les tours, OSV
# est joué en local (127.0.0.1, jamais mandaté) et les autres sources restent fermées.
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
	until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")" = 200 ]; do
		kill -0 "$serve" 2>/dev/null || { cat "$tmp/serve.log"; exit 1; }
		sleep 0.05
	done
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
idle_ms=$(( $(cpu_ms "$collect") - c0 ))
check "collect : CPU sur 30 s de repos" "$idle_ms" "$BUDGET_COLLECT_IDLE_CPU_MS" ms
kill "$collect"

# --- collect, tours de rapprochement
# Le parc du banc des verrous, passé une fois par le vrai code (tools/perf/locks seed), puis le
# collecteur réel : un tour où OSV annonce toutes les fiches modifiées (tout est téléchargé,
# décodé et réécrit : le tour complet, ramené au millier de constats), puis des tours où rien
# ne change, le cas de chaque demi-heure. Le premier tour est aussi le premier d'une nouvelle
# version d'Argonis (le banc est passé avec une autre) : il relit toutes les fiches.
go build -o "$tmp/locks" ./tools/perf/locks
"$tmp/locks" seed "$tmp/cycles.db" 3 2>/dev/null
findings=$("$tmp/locks" findings "$tmp/cycles.db")
osv_port=$(( 20000 + RANDOM % 20000 ))
"$tmp/locks" osv "127.0.0.1:$osv_port" 3 >"$tmp/osv.log" 2>&1 &
osv=$!
pids+=("$osv")
# Le faux OSV doit répondre : s'il meurt (port pris…) ou tarde plus de 30 s, échec net.
for _ in $(seq 600); do
	curl -s -o /dev/null "http://127.0.0.1:$osv_port/v1/vulns/x" && break
	kill -0 "$osv" 2>/dev/null || { cat "$tmp/osv.log"; exit 1; }
	sleep 0.05
done
curl -s -o /dev/null "http://127.0.0.1:$osv_port/v1/vulns/x" || { echo "locks osv ne répond pas"; cat "$tmp/osv.log"; exit 1; }
env ARGONIS_DB="$tmp/cycles.db" HOME="$tmp" \
	ARGONIS_DOCKER=false ARGONIS_KUBERNETES=false ARGONIS_INCUS=false \
	ARGONIS_INTRUSION_INTERVAL=off ARGONIS_SELF_UPDATE=false ARGONIS_VERSION_CHECK=false \
	ARGONIS_OSV_URL="http://127.0.0.1:$osv_port" ARGONIS_KEV_URL=$closed ARGONIS_EPSS_URL=$closed ARGONIS_NVD_URL=$closed ARGONIS_EOL_URL=$closed ARGONIS_DEBIAN_TRACKER_URL=$closed ARGONIS_UBUNTU_TRACKER_URL=$closed \
	HTTP_PROXY=$closed HTTPS_PROXY=$closed NO_PROXY= \
	"$bin" collect >"$tmp/cycles.log" 2>&1 &
collect=$!
pids+=("$collect")
# cycle <mode OSV> : un rapprochement demandé, attendu jusqu'au bout ; cycle_ms : son CPU,
# peak_mb : la mémoire privée la plus haute relevée pendant le tour (toutes les 100 ms).
cycle() {
	curl -s -X PUT --data "$1" "http://127.0.0.1:$osv_port/mode"
	local c0 a
	c0=$(cpu_ms "$collect")
	"$tmp/locks" request "$tmp/cycles.db" match
	"$tmp/locks" wait "$tmp/cycles.db" running >/dev/null
	"$tmp/locks" wait "$tmp/cycles.db" done >"$tmp/cycle.out" 2>&1 &
	local waiter=$!
	peak_mb=0
	while kill -0 "$waiter" 2>/dev/null; do
		a=$(awk '/^RssAnon:/{print int($2/1024)}' "/proc/$collect/status")
		if [ "$a" -gt "$peak_mb" ]; then peak_mb=$a; fi
		sleep 0.1
	done
	wait "$waiter" || { cat "$tmp/cycle.out" "$tmp/cycles.log"; exit 1; }
	cycle_ms=$(( $(cpu_ms "$collect") - c0 ))
	echo "collect : tour $1 : $(sed 's/, .*//' "$tmp/cycle.out")"
}
cycle touch
full_ms=$cycle_ms full_peak=$peak_mb
cycle stable
same_ms=$cycle_ms
cycle stable
if [ "$cycle_ms" -lt "$same_ms" ]; then same_ms=$cycle_ms; fi
# L'envoi horaire de chaque secondaire, inchangé, reçu comme le dashboard le reçoit : il ne
# doit pas relancer de rapprochement. resend_ms : le CPU du collecteur jusqu'à la fin du tour
# qu'il aurait demandé, ou pendant un tour de boucle (10 s) s'il n'en a demandé aucun.
c0=$(cpu_ms "$collect")
"$tmp/locks" resend "$tmp/cycles.db" 3 >"$tmp/resend.out"
resent=$(grep -c "true" "$tmp/resend.out" || true)
if [ "$resent" -gt 0 ]; then
	"$tmp/locks" wait "$tmp/cycles.db" running >/dev/null
	"$tmp/locks" wait "$tmp/cycles.db" done >/dev/null
else
	sleep 11
fi
resend_ms=$(( $(cpu_ms "$collect") - c0 ))
kill "$collect"
echo "collect : $findings constats ; tour complet $full_ms ms, sans changement $same_ms ms (meilleur de deux) ; trois envois identiques des secondaires : $resent rapprochement(s) demandé(s), $resend_ms ms"
check "collect : CPU d'un tour complet, par millier de constats" "$(( full_ms * 1000 / findings ))" "$BUDGET_COLLECT_FULL_CPU_MS_PER_K" ms
check "collect : CPU d'un tour sans changement" "$same_ms" "$BUDGET_COLLECT_SAME_CPU_MS" ms
check "collect : pic de mémoire privée pendant un tour" "$full_peak" "$BUDGET_COLLECT_CYCLE_ANON_MB" Mo
check "collect : rapprochements dus à 3 envois identiques" "$resent" 0 ""
# Régime établi, sur une heure : l'inventaire de l'heure et le rapprochement de la demi-heure
# (deux tours où rien ne change), l'envoi horaire des trois secondaires, plus 120 fois les 30 s
# de repos mesurées plus haut.
check "collect : CPU d'une heure de régime établi" "$(( 2 * same_ms + resend_ms + 120 * idle_ms ))" "$BUDGET_COLLECT_HOUR_CPU_MS" ms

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
