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

## Journal des changements et versions

Les versions se coupent avec Changesets, pour le serveur comme pour le desktop : voir
[docs/RELEASING.md](../../docs/RELEASING.md). Chaque changement visible ajoute un changeset dans
sa PR ; la PR « Versions à publier » écrit `CHANGELOG.md`, monte `package.json`, `Cargo.toml` et
`Cargo.lock`, et sa fusion pose le tag `desktop-vX.Y.Z` puis lance `desktop.yml`, qui teste,
construit Linux, Windows et macOS (Apple Silicon) et publie la release GitHub (notes = la section
du journal ; pour une bêta, les changesets en attente) avec les fichiers du flux de mise à jour.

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
| `notes.sh <X.Y.Z\|pending> [journal] [paquet]` | affiche le texte d'une version, tiré du journal, ou les changesets en attente |
| `feed.sh <version> <dossier> <plateforme>=<programme>…` | écrit le flux |
| `test.sh` | auto-test dans un dépôt jetable (lancé aussi par la CI) |
