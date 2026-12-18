#!/usr/bin/env bash
# Affiche le texte d'une version, tiré d'un journal (desktop/CHANGELOG.md par défaut) : la section
# `## [X.Y.Z] - date`, sans son titre. `pending` affiche à la place les changesets en attente
# (.changeset/*.md) qui concernent le paquet : le texte d'une préversion.
#   notes.sh <X.Y.Z|pending> [journal] [paquet]
set -euo pipefail
die() { echo "notes.sh: $*" >&2; exit 1; }
[ $# -ge 1 ] && [ $# -le 3 ] || die "usage : notes.sh <X.Y.Z|pending> [journal] [paquet]"
root=$(git rev-parse --show-toplevel) || die "pas dans un dépôt git"
log=$root/${2:-desktop/CHANGELOG.md}
pkg=${3:-argonis-desktop}

if [ "$1" = pending ]; then
    shopt -s nullglob
    for f in "$root"/.changeset/*.md; do
        [ "$(basename "$f")" = README.md ] && continue
        # en-tête YAML : une ligne "paquet": niveau par paquet concerné
        awk -v p="\"$pkg\"" 'NR == 1 && $0 == "---" { head = 1; next }
            head && $0 == "---" { exit !found }
            head && index($0, p ":") == 1 { found = 1 }' "$f" || continue
        awk 'n >= 2 { print } $0 == "---" { n++ }' "$f" | sed '/./,$!d' | sed '1s/^/- /; 2,$s/^/  /'
    done
    exit 0
fi

[ -f "$log" ] || die "pas de $log"
awk -v want="$1" '
    { sub(/\r$/, "") }
    /^## / {
        name = $0; sub(/^## \[?/, "", name); sub(/[] ].*$/, "", name)
        on = (name == want); next
    }
    /^\[[^]]+\]: / { on = 0 }
    on { print }
' "$log" | sed -e :a -e '/^[[:space:]]*$/{$d;N;ba' -e '}' | sed '/./,$!d'
