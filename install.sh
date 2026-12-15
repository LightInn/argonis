#!/bin/sh
# Installe ou met à jour Argonis à partir de la dernière release GitHub, puis lance
# l'assistant qui pose les questions (rôle, Coolify, accès au dashboard…) :
#
#   curl -fsSL https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo sh
#
# Fork privé seulement : ajoutez un jeton GitHub (lecture seule du contenu du dépôt) :
#
#   curl -fsSL -H "Authorization: Bearer $TOKEN" \
#     https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo GITHUB_TOKEN="$TOKEN" sh
#
# Sans question (options de "argonis setup") :
#
#   curl -fsSL …/install.sh | sudo sh -s -- --yes
#   curl -fsSL …/install.sh | sudo sh -s -- secondaire --token argonis1.…
#
# Variables : ARGONIS_VERSION (ex. v0.2.0, défaut : la dernière), GITHUB_TOKEN,
# ARGONIS_DOWNLOAD_ONLY=1 (télécharge et vérifie sans installer).
set -eu

REPO=${ARGONIS_REPO:-LightInn/argonis}
API=${ARGONIS_API:-https://api.github.com}
VERSION=${ARGONIS_VERSION:-latest}
TOKEN=${GITHUB_TOKEN:-${GH_TOKEN:-}}

say() { printf 'argonis: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }

for cmd in curl tar sha256sum uname mktemp awk; do
	command -v "$cmd" >/dev/null 2>&1 || die "commande manquante : $cmd"
done
[ "$(uname -s)" = Linux ] || die "seul Linux est pris en charge"
case "$(uname -m)" in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "architecture non prise en charge : $(uname -m)" ;;
esac
if [ "${ARGONIS_DOWNLOAD_ONLY:-}" != 1 ] && [ "$(id -u)" -ne 0 ]; then
	die "à lancer en root : curl … | sudo sh"
fi

# Appel à l'API GitHub, avec le jeton s'il est fourni.
fetch() { # url accept sortie
	if [ -n "$TOKEN" ]; then
		curl -fsSL --proto '=https' --tlsv1.2 -H "Accept: $2" -H "Authorization: Bearer $TOKEN" -o "$3" "$1"
	else
		curl -fsSL --proto '=https' --tlsv1.2 -H "Accept: $2" -o "$3" "$1"
	fi
}
case "$API" in https://*) ;; *) fetch() { # tests locaux uniquement
	curl -fsSL -H "Accept: $2" -o "$3" "$1"
}; ;; esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

if [ "$VERSION" = latest ]; then
	REL="$API/repos/$REPO/releases/latest"
else
	REL="$API/repos/$REPO/releases/tags/$VERSION"
fi
fetch "$REL" application/vnd.github+json "$TMP/release.json" ||
	die "release introuvable ($REL). Fork privé ou limite de l'API atteinte ? Passez GITHUB_TOKEN."

TAG=$(tr ',' '\n' <"$TMP/release.json" | sed -n 's/^ *"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
[ -n "$TAG" ] || die "réponse de l'API illisible"
ARCHIVE="argonis_${TAG}_linux_${ARCH}.tar.gz"

# Associe chaque fichier de la release à son URL d'API (seule voie qui marche aussi en privé).
tr ',{}' '\n\n\n' <"$TMP/release.json" | awk '
	/"url": *"[^"]*\/releases\/assets\/[0-9]+"/ { u = $0; sub(/^.*"url": *"/, "", u); sub(/".*$/, "", u); next }
	/"name": *"/ && u != "" { n = $0; sub(/^.*"name": *"/, "", n); sub(/".*$/, "", n); print n, u; u = "" }
' >"$TMP/assets"

asset() { # nom sortie
	url=$(awk -v n="$1" '$1 == n { print $2; exit }' "$TMP/assets")
	[ -n "$url" ] || die "fichier $1 absent de la release $TAG"
	fetch "$url" application/octet-stream "$2" || die "téléchargement de $1 impossible"
}

say "téléchargement d'Argonis $TAG ($ARCH)"
asset "$ARCHIVE" "$TMP/$ARCHIVE"
asset SHA256SUMS "$TMP/SHA256SUMS"
(cd "$TMP" && grep " $ARCHIVE\$" SHA256SUMS | sha256sum -c - >/dev/null) ||
	die "somme SHA-256 invalide pour $ARCHIVE : téléchargement corrompu ou altéré"
tar -C "$TMP" -xzf "$TMP/$ARCHIVE"
DIR="$TMP/argonis_${TAG}_linux_${ARCH}"

if [ "${ARGONIS_DOWNLOAD_ONLY:-}" = 1 ]; then
	mkdir -p ./argonis-"$TAG"
	cp -r "$DIR"/. ./argonis-"$TAG"/
	say "vérifié et extrait dans ./argonis-$TAG"
	exit 0
fi

sh "$DIR/deploy/install.sh" "$DIR/argonis" "$@"
