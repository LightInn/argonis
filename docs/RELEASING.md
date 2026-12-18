# Publier une version

Deux paquets, versionnés à part avec [Changesets](https://github.com/changesets/changesets) :

| Paquet | Où vit la version | Tag | Workflow qui publie |
|---|---|---|---|
| `argonis` (le serveur Go) | `cmd/argonis/package.json` | `vX.Y.Z` | `release.yml` |
| `argonis-desktop` | `desktop/package.json`, recopiée dans `desktop/Cargo.toml` | `desktop-vX.Y.Z` | `desktop.yml` |

Les préfixes des tags ne changent pas : les copies installées d'Argonis Desktop cherchent les
releases `desktop-vX.Y.Z`, la mise à jour du serveur la release « Latest » `vX.Y.Z`.

## Dans chaque PR : un changeset

Un changement visible ajoute un fichier dans `.changeset/`, dans la même PR :

```bash
npm ci            # une fois
npm run change    # choisir le paquet, le niveau (patch, minor, major), écrire la phrase
```

La phrase est en français simple, pour la personne qui utilise Argonis, la zone en gras :
`**Failles :** les failles d'une image se trient par score.` Un changement qui touche les deux
paquets les coche tous les deux. `npm run status` montre ce qui attend.

| Niveau | Quand |
|---|---|
| `patch` | une correction, rien de nouveau à apprendre |
| `minor` | une nouveauté, un réglage, un écran |
| `major` | une rupture : configuration à changer, contrat d'API retiré |

## Publier

Rien à lancer à la main. Sur `main`, `.github/workflows/versions.yml` tient à jour une PR
« Versions à publier » : versions montées, `CHANGELOG.md` de chaque paquet écrit (`## [X.Y.Z] -
date`, puis Ruptures, Nouveautés, Corrections), `Cargo.toml` et `Cargo.lock` recopiés
(`tools/release/sync.mjs`). La fusionner publie : `tools/release/tag.mjs` pose le tag de chaque
paquet dont la version est nouvelle et lance son workflow, qui construit, teste et crée la
release GitHub avec la section du journal pour notes.

À la main, si besoin (depuis `main` à jour) :

```bash
npm run version               # ce que fait la PR : versions, journaux, Cargo
node tools/release/tag.mjs --dry-run
npm run release               # tags + workflows (demande gh connecté)
```

## Préversion d'Argonis Desktop

```bash
npm run beta -- --dry-run     # desktop-vX.Y.Z-beta.N : X.Y.Z = la version que donneront les changesets en attente
npm run beta                  # tag + push : desktop.yml publie une préversion (notes = les changesets en attente)
```

Personne n'est basculé sur une préversion. Le détail des mises à jour du desktop est dans
[desktop/docs/RELEASING.md](../desktop/docs/RELEASING.md).
