#!/usr/bin/env bash
# Coupe une version d'Argonis Desktop : prépare le journal des changements, le numéro de version,
# le tag `desktop-vX.Y.Z[-beta.N]` et le pousse ; la CI (.github/workflows/desktop.yml) construit
# et publie. Rien n'est modifié si un contrôle échoue.
#
#   cut.sh beta   [--dry-run]    tag desktop-vX.Y.Z-beta.N sur la pointe de main (aucun commit)
#   cut.sh stable <X.Y.Z> [--dry-run]
#       commit « Desktop X.Y.Z » (CHANGELOG + Cargo.toml + Cargo.lock), tag desktop-vX.Y.Z, un seul
#       push atomique de main et du tag

set -euo pipefail
die() { echo "cut.sh: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)

kind=${1:-}
case $kind in beta | stable) shift ;; *) die "usage : cut.sh beta|stable [X.Y.Z] [--dry-run]" ;; esac
new=""
dry=0
for a in "$@"; do
    case $a in
        --dry-run) dry=1 ;;
        [0-9]*) new=$a ;;
        *) die "argument inconnu : $a" ;;
    esac
done

root=$(git rev-parse --show-toplevel) || die "pas dans un dépôt git"
cd "$root"
log=desktop/CHANGELOG.md

[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die "à lancer depuis la branche main"
git diff --quiet HEAD -- desktop .github || die "des changements non commités dans desktop/ ou .github/"
git fetch -q origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || die "main n'est pas égale à origin/main (pull ou push d'abord)"

unreleased=$(bash "$here/notes.sh" Unreleased | grep -c '^- ' || true)
[ "$unreleased" -gt 0 ] || die "rien sous « Unreleased » dans $log : chaque changement visible y ajoute une ligne"

case $kind in
    beta)
        version=$(bash "$here/version.sh" beta)
        ;;
    stable)
        [ -n "$new" ] || die "donnez la version : cut.sh stable X.Y.Z"
        grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' <<<"$new" || die "'$new' n'est pas X.Y.Z"
        version=$new
        ;;
esac
tag=desktop-v$version
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "le tag $tag existe déjà"

echo "== $kind $version (tag $tag)"
echo "-- notes :"
bash "$here/notes.sh" Unreleased
[ "$dry" = 1 ] && { echo "-- dry-run : rien n'est modifié"; exit 0; }

if [ "$kind" = beta ]; then
    git tag -a "$tag" -m "Argonis Desktop $version"
    git push origin "refs/tags/$tag"
    echo "cut.sh : $tag poussé, la CI publie la préversion"
    exit 0
fi

day=$(date +%F)
prev=$(bash "$here/version.sh" last-stable | sed 's/^desktop-v//')
tmp=$(mktemp)
awk -v v="$version" -v d="$day" '
    /^## \[Unreleased\]/ && !done { print; print ""; print "### Added"; print ""; print "### Changed"; print ""; print "### Fixed"; print ""; print "## [" v "] - " d; done = 1; next }
    { print }
' "$log" >"$tmp"
if [ -n "$prev" ]; then
    sed -i "s#^\[Unreleased\]:.*#[Unreleased]: https://github.com/LightInn/argonis/compare/desktop-v$version...HEAD\n[$version]: https://github.com/LightInn/argonis/compare/desktop-v$prev...desktop-v$version#" "$tmp"
else
    sed -i "s#^\[Unreleased\]:.*#[Unreleased]: https://github.com/LightInn/argonis/compare/desktop-v$version...HEAD\n[$version]: https://github.com/LightInn/argonis/releases/tag/desktop-v$version#" "$tmp"
fi
mv "$tmp" "$log"
sed -i "0,/^version = \"[0-9.]*\"/s//version = \"$version\"/" desktop/Cargo.toml
(cd desktop && cargo update --workspace --offline -q 2>/dev/null || cargo update --workspace -q)
git add "$log" desktop/Cargo.toml desktop/Cargo.lock
git commit -q -m "Desktop $version"
git tag -a "$tag" -m "Argonis Desktop $version"
git push --atomic origin main "refs/tags/$tag"
echo "cut.sh : $tag poussé, la CI publie la version"
