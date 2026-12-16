# Publier Argonis Desktop

Comment Argonis Desktop est versionné, comment une version est coupée et comment les copies
installées se mettent à jour. Tout est repris de la façon dont Thresh est publié.

## Versions

SemVer. Les tags sont `desktop-vX.Y.Z` (stable, release GitHub **Latest**) et
`desktop-vX.Y.Z-beta.N` (préversion). La version du workspace est dans `desktop/Cargo.toml`
(`[workspace.package] version`).

| Compilation | Version affichée | Faite par |
|---|---|---|
| stable | `0.2.0` | `desktop.yml`, d'après le tag |
| bêta | `0.2.0-beta.1` | `desktop.yml`, d'après le tag |
| locale | `0.2.0-dev+abc1234` (ou la version du tag si on est dessus) | `build.rs` |

`build.rs` lit `ARGONIS_DESKTOP_VERSION` (posée par la CI) et sinon git. Les propriétés du `.exe`
Windows portent la même version.

## Journal des changements

`CHANGELOG.md` est le texte des versions. Un changement visible = une ligne sous
`## [Unreleased]`, dans la bonne catégorie (`Added`, `Changed`, `Fixed`, `Removed`), en français
simple, avec la zone en gras : `- **Failles :** …`.

## Couper une version

```bash
git checkout main && git pull
bash desktop/tools/release/cut.sh beta --dry-run      # le plan et les notes, rien ne change
bash desktop/tools/release/cut.sh beta                # tag + push : la CI publie la préversion
bash desktop/tools/release/cut.sh stable 0.2.0 --dry-run
bash desktop/tools/release/cut.sh stable 0.2.0        # commit « Desktop 0.2.0 », tag, push atomique
```

`cut.sh` vérifie d'abord : branche `main` à jour avec `origin/main`, pas de changement non commité
dans `desktop/` ni `.github/`, des lignes sous Unreleased, un tag encore libre. Rien n'est changé
si un contrôle échoue. Le tag poussé lance `.github/workflows/desktop.yml`, qui teste, construit
Linux, Windows et macOS (Apple Silicon), puis publie la release GitHub (notes = la section du
CHANGELOG) avec les fichiers du flux de mise à jour. Les tests ne tournent pas sur le tag : il pointe
sur un commit de `main` déjà testé.

## Mises à jour automatiques

Une copie publiée (`platform/update.rs`) regarde le flux 8 secondes après son démarrage, puis
toutes les 30 minutes. Le flux, ce sont les **releases GitHub** du dépôt (public, aucun jeton) :
l'application lit la liste par l'API (`/repos/LightInn/argonis/releases`), retient la plus récente
release `desktop-vX.Y.Z` qui n'est ni un brouillon ni une préversion (les releases `vX.Y.Z` du
serveur sont ignorées), puis lit ses fichiers :

| Fichier | Contenu |
|---|---|
| `update.json` | la version et, par plateforme (`linux-x64`, `windows-x64`), fichier, SHA-256 et taille du programme |
| `argonis-desktop-<plateforme>.gz` | le programme, compressé |

`tools/release/feed.sh` les écrit, la CI les joint à la release. Une bêta est publiée en préversion :
personne n'est basculé sur une bêta. Une release desktop n'est jamais marquée « Latest »
(`--latest=false`) : ce marqueur appartient au serveur Argonis, dont la mise à jour lit
`/releases/latest`.

L'application télécharge le programme à côté d'elle (`.new`), ne le garde que si taille et SHA-256
sont ceux du manifeste, puis l'échange d'un clic (`.old` supprimé au démarrage suivant) et se
relance. Le dossier du programme doit être accessible en écriture (un installé dans
`~/.local/share/argonis-desktop` ou `%LOCALAPPDATA%\Programs\Argonis` l'est ; un paquet système
non : l'application le dit dans Réglages).

## Scripts (`desktop/tools/release/`)

| Script | Rôle |
|---|---|
| `version.sh cargo\|beta\|last\|last-stable` | affiche une version ou le dernier tag |
| `notes.sh <Unreleased\|X.Y.Z>` | affiche le texte d'une version, tiré du CHANGELOG |
| `cut.sh beta\|stable [X.Y.Z] [--dry-run]` | coupe une version |
| `feed.sh <version> <dossier> <plateforme>=<programme>…` | écrit le flux |
| `test.sh` | auto-test dans un dépôt jetable (lancé aussi par la CI) |
