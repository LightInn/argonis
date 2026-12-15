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
Linux et Windows, publie la release GitHub (notes = la section du CHANGELOG) et, pour une version
stable, le flux de mise à jour.

## Mises à jour automatiques

Une copie publiée (`platform/update.rs`) regarde le flux 8 secondes après son démarrage, puis
toutes les 15 minutes. Le dépôt GitHub est **privé** : le flux est donc lu dans un **bucket public**
(Cloudflare R2), à l'adresse `ARGONIS_DESKTOP_UPDATES_URL` fixée **à la compilation** par la CI
(vide : aucune recherche, comme pour une compilation locale).

Le flux, sous `desktop/stable/` du bucket :

| Fichier | Contenu |
|---|---|
| `update.json` | la version et, par plateforme (`linux-x64`, `windows-x64`), fichier, SHA-256 et taille du programme |
| `argonis-desktop-<plateforme>.gz` | le programme, compressé |

`tools/release/feed.sh` les écrit, `tools/release/publish.py` les dépose (programmes d'abord,
manifeste en dernier). Une bêta n'est que sur GitHub : personne n'est basculé sur une bêta.

L'application télécharge le programme à côté d'elle (`.new`), ne le garde que si taille et SHA-256
sont ceux du manifeste, puis l'échange d'un clic (`.old` supprimé au démarrage suivant) et se
relance. Le dossier du programme doit être accessible en écriture (un installé dans
`~/.local/share/argonis-desktop` ou `%LOCALAPPDATA%\Programs\Argonis` l'est ; un paquet système
non : l'application le dit dans Réglages).

### À configurer une fois

1. Créer un bucket R2 public (ou un domaine relié à lui) ; noter son adresse publique.
2. Dans les *variables* du dépôt : `ARGONIS_DESKTOP_UPDATES_URL` (adresse publique, sans `/` final),
   `R2_ENDPOINT` (`https://<compte>.r2.cloudflarestorage.com`) et `R2_BUCKET`.
3. Dans les *secrets* : `gh secret set R2_ACCESS_KEY_ID` et `gh secret set R2_SECRET_ACCESS_KEY`.

Sans ces réglages la release GitHub sort quand même et la publication du flux est sautée (dit dans
le journal de la CI) : les copies déjà installées ne sont simplement pas prévenues.

## Scripts (`desktop/tools/release/`)

| Script | Rôle |
|---|---|
| `version.sh cargo\|beta\|last\|last-stable` | affiche une version ou le dernier tag |
| `notes.sh <Unreleased\|X.Y.Z>` | affiche le texte d'une version, tiré du CHANGELOG |
| `cut.sh beta\|stable [X.Y.Z] [--dry-run]` | coupe une version |
| `feed.sh <version> <dossier> <plateforme>=<programme>…` | écrit le flux |
| `publish.py stable <dossier>` | dépose le flux dans le bucket (`--self-test` : vérifie la signature) |
| `test.sh` | auto-test dans un dépôt jetable (lancé aussi par la CI) |
