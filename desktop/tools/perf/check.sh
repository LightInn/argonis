#!/usr/bin/env bash
# Budgets d'Argonis Desktop, joués par la CI à côté des tests (desktop.yml) :
#   bash tools/perf/check.sh            dépendances compilées (toutes plateformes)
#   bash tools/perf/check.sh <binaire>  et taille du binaire de release linux
# En commentaire : la mesure de référence (décembre 2026). Relever un budget se justifie
# dans le message de commit.
set -euo pipefail
cd "$(dirname "$0")/../.."

BUDGET_CRATES=370     # crates compilées pour la plateforme courante (340)
BUDGET_CRATES_ALL=490 # toutes plateformes confondues (451)
BUDGET_BINARY_KB=15000 # binaire linux x86_64, en Ko (13 800)
# Crates écartées exprès : une seconde pile crypto (ring : aws-lc-rs fait déjà TLS et les
# certificats), OpenSSL (binaire non autonome), wgpu (glow suffit, 10 Mo de plus).
FORBIDDEN="ring openssl-sys native-tls wgpu"

failed=0
check() {
	local verdict=ok
	if [ "$2" -gt "$3" ]; then verdict="ÉCHEC"; failed=1; fi
	printf '%-36s %7s  budget %7s  %s\n' "$1" "$2" "$3" "$verdict"
}
crates() { cargo tree --locked --color never -e normal --prefix none -p argonis-desktop "$@" | sed 's/ (.*//' | sort -u; }

all=$(crates --target all)
for c in $FORBIDDEN; do
	if grep -q "^$c v" <<<"$all"; then
		echo "ÉCHEC : $c est compilée ; chemin :" >&2
		cargo tree --locked --color never -e normal --target all -i "$c" >&2 || true
		failed=1
	fi
done
check "crates (plateforme courante)" "$(crates | wc -l)" "$BUDGET_CRATES"
check "crates (toutes plateformes)" "$(wc -l <<<"$all")" "$BUDGET_CRATES_ALL"
if [ $# -ge 1 ]; then
	check "binaire (Ko)" "$(( $(stat -c %s "$1") / 1000 ))" "$BUDGET_BINARY_KB"
fi
if [ "$failed" = 1 ]; then
	echo "Un budget est dépassé : voir tools/perf/check.sh." >&2
	exit 1
fi
