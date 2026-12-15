#!/usr/bin/env bash
# Affiche la version d'Argonis Desktop pour un canal, d'après desktop/Cargo.toml et les tags git.
# Ne demande que git et les outils POSIX (le runner Linux, Git Bash).
#
#   version.sh cargo        0.2.0   (la version du workspace, dans desktop/Cargo.toml)
#   version.sh beta         0.2.0-beta.3  (le prochain numéro libre parmi les tags desktop-v0.2.0-beta.*)
#   version.sh last         le dernier tag desktop-v* (bêta ou stable) atteignable depuis HEAD
#   version.sh last-stable  le dernier tag desktop-vX.Y.Z atteignable depuis HEAD
#   (les deux derniers n'affichent rien quand il n'y en a pas)

set -euo pipefail
die() { echo "version.sh: $*" >&2; exit 1; }

root=$(git rev-parse --show-toplevel 2>/dev/null) || die "pas dans un dépôt git"
cd "$root"
manifest=desktop/Cargo.toml

cargo_version() {
    [ -f "$manifest" ] || die "pas de $manifest"
    local v
    v=$(awk '
        { sub(/\r$/, "") }
        /^[ \t]*\[/ { t = $0; gsub(/[ \t]/, "", t); sec = t; next }
        sec == "[workspace.package]" && /^[ \t]*version[ \t]*=/ {
            v = $0; sub(/^[^=]*=[ \t]*"/, "", v); sub(/".*$/, "", v); print v; exit
        }' "$manifest")
    grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' <<<"$v" || die "la version '$v' de $manifest n'est pas X.Y.Z"
    printf '%s\n' "$v"
}

last_tag() {
    if [ "$2" = stable ]; then
        git describe --tags --abbrev=0 --match 'desktop-v[0-9]*' --exclude 'desktop-v*-*' "$1" 2>/dev/null || true
    else
        git describe --tags --abbrev=0 --match 'desktop-v[0-9]*' "$1" 2>/dev/null || true
    fi
}

case ${1:-} in
    cargo | stable) cargo_version ;;
    beta)
        v=$(cargo_version)
        re=$(printf '%s' "$v" | sed 's/\./\\./g')
        n=$(git tag -l "desktop-v$v-beta.*" | tr -d '\r' | sed -n "s/^desktop-v$re-beta\.\([0-9][0-9]*\)\$/\1/p" | sort -n | tail -n 1)
        echo "$v-beta.$(( ${n:-0} + 1 ))" ;;
    last) last_tag "${2:-HEAD}" any ;;
    last-stable) last_tag "${2:-HEAD}" stable ;;
    *) die "usage : version.sh cargo|beta|last [ref]|last-stable [ref]" ;;
esac
