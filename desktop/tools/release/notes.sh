#!/usr/bin/env bash
# Affiche le texte d'une version, tiré de desktop/CHANGELOG.md : la section `## [X.Y.Z]` ou
# `## [Unreleased]`, sans son titre.
#   notes.sh <Unreleased|X.Y.Z[-beta.N]>
set -euo pipefail
die() { echo "notes.sh: $*" >&2; exit 1; }
[ $# -eq 1 ] || die "usage : notes.sh <Unreleased|X.Y.Z>"
root=$(git rev-parse --show-toplevel) || die "pas dans un dépôt git"
log=$root/desktop/CHANGELOG.md
[ -f "$log" ] || die "pas de $log"
awk -v want="$1" '
    { sub(/\r$/, "") }
    /^## \[/ {
        name = $0; sub(/^## \[/, "", name); sub(/\].*$/, "", name)
        on = (name == want); next
    }
    /^\[[^]]+\]: / { on = 0 }
    on { print }
' "$log" | sed -e :a -e '/^[[:space:]]*$/{$d;N;ba' -e '}' | sed '/./,$!d'
