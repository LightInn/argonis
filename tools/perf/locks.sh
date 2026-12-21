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
# PAGE_MAX_MS (le dashboard sert l'instantané précédent pendant une analyse ; une page n'attend
# un calcul qu'au plus une fois par intervalle entre deux recalculs). En fin de parcours,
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
	CGO_ENABLED=0 go build -trimpath -tags grpcnotrace -o "$bin" ./cmd/argonis
fi
go build -o "$tmp/locks" ./tools/perf/locks
db=$tmp/argonis.db
t0=$(now_ms)
"$tmp/locks" seed "$db" "$secondaries" 2>/dev/null
echo "base du banc : $(( $(now_ms) - t0 )) ms"

# --- 0. serve écoute tout de suite, base tenue ou impossible à ouvrir
# start_serve <base> : lance serve, attend /healthz, rend le délai ; $serve est son processus.
start_serve() {
	port=$(( 20000 + RANDOM % 20000 ))
	local t0
	t0=$(now_ms)
	ARGONIS_DB=$1 ARGONIS_LISTEN=127.0.0.1:$port "$bin" serve >>"$tmp/serve0.log" 2>&1 &
	serve=$!
	pids+=("$serve")
	until curl -s -o /dev/null "http://127.0.0.1:$port/healthz"; do
		kill -0 "$serve" 2>/dev/null || { cat "$tmp/serve0.log"; fail "serve s'est arrêté"; exit 1; }
		sleep 0.01
	done
	listen=$(( $(now_ms) - t0 ))
}
# wait_page <secondes> : attend que / réponde 200, rend le délai en ms dans $waited.
wait_page() {
	local t0 code
	t0=$(now_ms)
	while :; do
		code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")
		[ "$code" = 200 ] && break
		[ $(( $(now_ms) - t0 )) -gt $(( $1 * 1000 )) ] && break
		sleep 0.1
	done
	waited=$(( $(now_ms) - t0 ))
	[ "$code" = 200 ]
}

"$tmp/locks" hold "$db" 8 >"$tmp/hold.out" 2>&1 &
holder=$!
pids+=("$holder")
until grep -q tenu "$tmp/hold.out"; do sleep 0.05; done
start_serve "$db"
echo "serve : en écoute en $listen ms, verrou tenu par une mise à niveau"
[ "$listen" -le 2000 ] || fail "serve a mis $listen ms à écouter, base tenue (au plus 2000)"
state=$(curl -s -D - -o /dev/null "http://127.0.0.1:$port/healthz" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-argonis-state"{print $2}')
[ "$state" = ouverture ] || fail "/healthz, base tenue : état « $state » (ouverture attendu)"
body=$(curl -s -w '\n%{http_code}' "http://127.0.0.1:$port/failles")
case "$body" in *"Ouverture de la base"*503) echo "serve : page d'attente servie pendant l'ouverture" ;; *) fail "/failles, base tenue : pas de page d'attente" ;; esac
wait "$holder"
wait_page 15 || fail "/ ne répond pas 15 s après la fin de la mise à niveau"
echo "serve : / → 200, $waited ms après la fin de la mise à niveau"
kill "$serve"
wait "$serve" 2>/dev/null || true

absent=$tmp/absent/argonis.db
start_serve "$absent"
sleep 3
kill -0 "$serve" 2>/dev/null || fail "serve est sorti faute de base (boucle de redémarrages)"
headers=$(curl -s -D - -o /dev/null "http://127.0.0.1:$port/healthz" | tr -d '\r')
cause=$(awk -F': ' 'tolower($1)=="x-argonis-cause"{print $2}' <<<"$headers")
state=$(awk -F': ' 'tolower($1)=="x-argonis-state"{print $2}' <<<"$headers")
echo "serve : base impossible à ouvrir, toujours en marche ; état $state, cause affichée : $cause"
[ -n "$cause" ] || fail "/healthz, ouverture en échec : pas de cause"
[ "$state" = erreur ] || fail "/healthz, ouverture en échec : état « $state » (erreur attendu)"
if out=$(ARGONIS_DB=$absent ARGONIS_LISTEN=127.0.0.1:$port "$bin" status 2>&1); then
	fail "argonis status : code 0 alors que le dashboard n'a pas de base"
fi
grep -q "^dashboard .*base inaccessible" <<<"$out" || fail "argonis status ne dit pas « base inaccessible » : $out"
curl -s "http://127.0.0.1:$port/" | grep -q "Dernier essai" || fail "/, ouverture en échec : cause absente de la page"
mkdir "$tmp/absent"
wait_page 40 || fail "/ ne répond pas 40 s après que la base est devenue possible"
echo "serve : base ouverte au nouvel essai automatique, / → 200 $waited ms après"
kill "$serve"
wait "$serve" 2>/dev/null || true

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
wait_page 30 || fail "/ ne répond pas 30 s après le démarrage, pendant le rapprochement"
echo "serve : / → 200 $waited ms après ces visites"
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
