#!/usr/bin/env bash
# Auto-test des scripts de version, dans un dépôt jetable : bash desktop/tools/release/test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "ÉCHEC : $*" >&2; exit 1; }
eq() { [ "$1" = "$2" ] || fail "$3 : attendu '$2', obtenu '$1'"; }

cd "$tmp"
git init -q -b main
git config user.email t@t && git config user.name t
mkdir -p desktop
printf '[workspace]\n\n[workspace.package]\nversion = "0.2.0"\nedition = "2024"\n' >desktop/Cargo.toml
cat >desktop/CHANGELOG.md <<'LOG'
# Changelog

## [Unreleased]

### Added
- **Failles :** une ligne.

## [0.1.0] - 2026-01-01

### Added
- La première.

[Unreleased]: x
LOG
git add -A && git commit -qm init

eq "$(bash "$here/version.sh" cargo)" 0.2.0 "version cargo"
eq "$(bash "$here/version.sh" beta)" 0.2.0-beta.1 "première bêta"
git tag desktop-v0.2.0-beta.1
eq "$(bash "$here/version.sh" beta)" 0.2.0-beta.2 "seconde bêta"
eq "$(bash "$here/version.sh" last)" desktop-v0.2.0-beta.1 "dernier tag"
eq "$(bash "$here/version.sh" last-stable)" "" "pas de stable"
git tag desktop-v0.1.0
eq "$(bash "$here/version.sh" last-stable)" desktop-v0.1.0 "dernier stable"

eq "$(bash "$here/notes.sh" Unreleased)" "### Added
- **Failles :** une ligne." "notes Unreleased"
eq "$(bash "$here/notes.sh" 0.1.0)" "### Added
- La première." "notes 0.1.0"

printf 'x' >"$tmp/bin"
bash "$here/feed.sh" 0.2.0 "$tmp/feed" linux-x64="$tmp/bin" windows-x64="$tmp/bin" >/dev/null
grep -q '"linux-x64":{"file":"argonis-desktop-linux-x64.gz"' "$tmp/feed/update.json" || fail "manifeste"
grep -q '"size":1' "$tmp/feed/update.json" || fail "taille"
gzip -dc "$tmp/feed/argonis-desktop-linux-x64.gz" | grep -qx x || fail "archive"
! bash "$here/feed.sh" latest "$tmp/f2" linux-x64="$tmp/bin" 2>/dev/null || fail "version invalide acceptée"
python3 "$here/publish.py" --self-test >/dev/null
echo "release tools : OK"
