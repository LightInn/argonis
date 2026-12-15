#!/usr/bin/env bash
# Écrit les fichiers dont un Argonis Desktop en marche se met à jour (desktop/crates/argonis-desktop/
# src/platform/update.rs) ; publish.py les dépose ensuite dans le bucket public :
#   argonis-desktop-<plateforme>.gz   le programme, compressé
#   update.json                       {"version": …, "assets": {"<plateforme>": {"file", "sha256", "size"}}}
# Le SHA-256 et la taille sont ceux du programme décompressé : l'application vérifie les deux
# avant d'installer quoi que ce soit.
#
#   feed.sh <version> <dossier de sortie> <plateforme>=<programme>...
#   ex. feed.sh 0.2.0 feed linux-x64=dist/argonis-desktop windows-x64=dist/argonis-desktop.exe

set -euo pipefail
die() { echo "feed.sh: $*" >&2; exit 1; }
[ $# -ge 3 ] || die "usage : feed.sh <version> <dossier> <plateforme>=<programme>..."
version=$1
out=$2
shift 2

grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-beta\.[0-9]+)?(\+[0-9A-Za-z.-]+)?$' <<<"$version" \
    || die "'$version' n'est pas une version que l'application sait comparer"
mkdir -p "$out"

assets=""
for pair in "$@"; do
    target=${pair%%=*}
    exe=${pair#*=}
    grep -Eq '^[a-z0-9]+(-[a-z0-9]+)*$' <<<"$target" || die "'$target' n'est pas un nom de plateforme"
    [ -s "$exe" ] || die "pas de programme à '$exe'"
    file="argonis-desktop-$target.gz"
    # -n : ni nom ni date dans l'archive, le même programme donne le même fichier
    gzip -9 -n -c "$exe" >"$out/$file"
    sha=$(sha256sum "$exe" | cut -d ' ' -f 1)
    size=$(wc -c <"$exe" | tr -d '[:space:]')
    assets="$assets${assets:+,}\"$target\":{\"file\":\"$file\",\"sha256\":\"$sha\",\"size\":$size}"
    echo "feed.sh: $file ($size octets, sha256 $sha)"
done
printf '{"version":"%s","assets":{%s}}\n' "$version" "$assets" >"$out/update.json"
echo "feed.sh: $out/update.json ($version)"
