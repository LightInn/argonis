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
"$tmp/locks" seed "$db" 2>/dev/null
echo "base du banc : $(( $(now_ms) - t0 )) ms"

osv_port=$(( 20000 + RANDOM % 20000 ))
"$tmp/locks" osv "127.0.0.1:$osv_port" &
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
	[ "$code" = 200 ] || fail "$page a répondu $code"
done
"$tmp/locks" wait "$db" done | tee "$tmp/scan1"
grep -qi "non récupérées\|locked\|busy" "$tmp/scan1" && fail "rapprochement : écritures perdues"
kill "$serve"

# --- 2. le collecteur ne perd rien pendant l'envoi d'un gros secondaire
"$tmp/locks" request "$db" match
"$tmp/locks" wait "$db" running
sleep 1
"$tmp/locks" ingest "$db" || fail "l'envoi du secondaire a échoué"
"$tmp/locks" wait "$db" done | tee "$tmp/scan2"
grep -qi "non récupérées\|locked\|busy" "$tmp/scan2" && fail "rapprochement pendant l'envoi : écritures perdues"
if grep -i "locked\|busy" "$tmp/collect.log" "$tmp/serve.log"; then fail "verrou dans les journaux"; fi

[ "$failed" = 0 ] && echo "ok"
exit "$failed"
