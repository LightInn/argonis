#!/usr/bin/env bash
# Verrous d'écriture, de bout en bout avec les vrais binaires, sur la base du banc
# (internal/collector/writelock_test.go : 116 cibles, 15 600 paquets, 13 700 fiches) :
#
#  1. pendant un rapprochement du collecteur qui réécrit toutes les fiches, `argonis serve`
#     démarre en moins de deux secondes et chaque page répond ;
#  2. pendant l'envoi complet du secondaire (le dashboard l'enregistre), le rapprochement du
#     collecteur se termine sans perdre une écriture (ni fiche non récupérée, ni « locked »).
#
#   tools/perf/locks.sh [binaire]     sans argument : construit le binaire
#   SECONDAIRES=3 tools/perf/locks.sh  parc trois fois plus gros (318 cibles, 44 000 constats)
#
# Pendant le rapprochement, les pages sont visitées en boucle : aucune ne doit attendre plus de
# PAGE_MAX_MS (le dashboard sert l'instantané précédent pendant un calcul). En fin de parcours,
# le pic de mémoire de chaque processus reste sous la moitié du MemoryHigh de son unité systemd.
#
# OSV est joué en local (tools/perf/locks) ; KEV, EPSS et NVD pointent sur un port fermé.
set -euo pipefail
cd "$(dirname "$0")/../.."

tmp=$(mktemp -d)
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup EXIT
now_ms() { date +%s%3N; }
peak_mb() { awk '/^VmHWM:/{print int($2/1024)}' "/proc/$1/status"; }
secondaries=${SECONDAIRES:-1}
PAGE_MAX_MS=2000
SERVE_PEAK_MB=256   # moitié du MemoryHigh d'argonis-web (512M)
COLLECT_PEAK_MB=512 # moitié du MemoryHigh d'argonis-collector (1G)
failed=0
fail() { echo "ÉCHEC : $*"; failed=1; }

bin=${1:-}
if [ -z "$bin" ]; then
	bin=$tmp/argonis
	CGO_ENABLED=0 go build -trimpath -o "$bin" ./cmd/argonis
fi
go build -o "$tmp/locks" ./tools/perf/locks
db=$tmp/argonis.db
t0=$(now_ms)
"$tmp/locks" seed "$db" "$secondaries" 2>/dev/null
echo "base du banc : $(( $(now_ms) - t0 )) ms"

osv_port=$(( 20000 + RANDOM % 20000 ))
"$tmp/locks" osv "127.0.0.1:$osv_port" "$secondaries" &
pids+=("$!")
until curl -s -o /dev/null "http://127.0.0.1:$osv_port/v1/vulns/x"; do sleep 0.05; done

closed=http://127.0.0.1:9
env ARGONIS_DB="$db" HOME="$tmp" \
	ARGONIS_DOCKER=false ARGONIS_KUBERNETES=false ARGONIS_INCUS=false \
	ARGONIS_INTRUSION_INTERVAL=off ARGONIS_SELF_UPDATE=false \
	ARGONIS_OSV_URL="http://127.0.0.1:$osv_port" ARGONIS_KEV_URL=$closed ARGONIS_EPSS_URL=$closed ARGONIS_NVD_URL=$closed \
	"$bin" collect >"$tmp/collect.log" 2>&1 &
collect=$!
pids+=("$collect")

# --- 1. serve démarre et répond pendant un rapprochement
"$tmp/locks" request "$db" match
"$tmp/locks" wait "$db" running
sleep 2 # le rapprochement en est aux téléchargements et aux écritures
port=$(( 20000 + RANDOM % 20000 ))
t0=$(now_ms)
ARGONIS_DB=$db ARGONIS_LISTEN=127.0.0.1:$port "$bin" serve >"$tmp/serve.log" 2>&1 &
serve=$!
pids+=("$serve")
until curl -s -o /dev/null "http://127.0.0.1:$port/healthz"; do
	kill -0 "$serve" 2>/dev/null || { cat "$tmp/serve.log"; fail "serve s'est arrêté"; exit 1; }
	sleep 0.01
done
listen=$(( $(now_ms) - t0 ))
echo "serve : en écoute en $listen ms pendant le rapprochement"
[ "$listen" -le 2000 ] || fail "serve a mis $listen ms à démarrer (au plus 2000)"
for page in / /failles /projets /historique /parametres; do
	read -r code secs < <(curl -s -o /dev/null -w '%{http_code} %{time_total}\n' "http://127.0.0.1:$port$page")
	echo "serve : $page → $code en $secs s"
	# 503 : la page « calcul en cours », honnête, si le premier calcul dépasse l'attente d'une page.
	[ "$code" = 200 ] || [ "$code" = 503 ] || fail "$page a répondu $code"
done
"$tmp/locks" wait "$db" done >"$tmp/scan1" 2>&1 &
waiter=$!
worst=0 worst_page=- visits=0
while kill -0 "$waiter" 2>/dev/null; do
	for page in / /failles /projets /healthz; do
		ms=$(curl -s -o /dev/null -w '%{time_total}' "http://127.0.0.1:$port$page?_=$visits" | awk '{print int($1*1000)}')
		if [ "$ms" -gt "$worst" ]; then worst=$ms worst_page=$page; fi
	done
	visits=$((visits + 1))
	sleep 0.2
done
cat "$tmp/scan1"
echo "serve : pire page pendant le rapprochement $worst ms ($worst_page, $visits tours de visite)"
[ "$worst" -le "$PAGE_MAX_MS" ] || fail "$worst_page a attendu $worst ms pendant le rapprochement (au plus $PAGE_MAX_MS)"
grep -qi "non récupérées\|locked\|busy" "$tmp/scan1" && fail "rapprochement : écritures perdues"
mb=$(peak_mb "$serve")
echo "serve : pic de mémoire $mb Mo"
[ "$mb" -le "$SERVE_PEAK_MB" ] || fail "serve : pic de mémoire $mb Mo (au plus $SERVE_PEAK_MB)"
kill "$serve"

# --- 2. le collecteur ne perd rien pendant l'envoi d'un gros secondaire
"$tmp/locks" request "$db" match
"$tmp/locks" wait "$db" running
sleep 1
"$tmp/locks" ingest "$db" || fail "l'envoi du secondaire a échoué"
"$tmp/locks" wait "$db" done | tee "$tmp/scan2"
grep -qi "non récupérées\|locked\|busy" "$tmp/scan2" && fail "rapprochement pendant l'envoi : écritures perdues"
if grep -i "locked\|busy" "$tmp/collect.log" "$tmp/serve.log"; then fail "verrou dans les journaux"; fi
mb=$(peak_mb "$collect")
echo "collect : pic de mémoire $mb Mo"
[ "$mb" -le "$COLLECT_PEAK_MB" ] || fail "collect : pic de mémoire $mb Mo (au plus $COLLECT_PEAK_MB)"

[ "$failed" = 0 ] && echo "ok"
exit "$failed"
