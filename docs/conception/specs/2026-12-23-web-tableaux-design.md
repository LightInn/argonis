# Dashboard : les listes sont des tableaux

Suite de [la refonte du desktop](2026-12-23-desktop-tableaux-design.md), côté web : même idée,
avec les moyens du dashboard (HTML rendu par le serveur, htmx, CSP stricte).

## Intention

Chaque liste est la projection d'un tableau que l'on filtre. Ce que l'on apprend sur une page vaut
pour les autres : mêmes onglets, même recherche, mêmes filtres, mêmes gestes. Le titre de la page
reste la réponse, et la filtrer la met à jour.

## Qui fait quoi

- **Le serveur** décide de tout ce qui change le contenu. `internal/web/grid` décrit les champs
  d'une liste (texte, choix, nombre), lit les règles de l'adresse, filtre, trie, et prépare onglets,
  puces et menus. Chaque liste a son `list_*.go`.
- **L'adresse est la vue** : `f=champ:op:valeur` (répété), `tri=[-]colonne`, `vue=`, `q=`. Elle se
  partage et se met en favori. Les paramètres d'avant (`kev`, `since`, `kind`, `relevance`…) gardent
  leur sens. Seuls les paramètres connus d'une liste sont recopiés dans ses liens : un paramètre
  forgé ne doit pas voyager, surtout devant une session limitée à un dossier.
- **Le navigateur** (`static/grid.js`) ne garde que ce qui lui est propre : colonnes masquées,
  largeurs, vues enregistrées (`localStorage`, par page). Sans ce fichier, les listes restent des
  liens et des formulaires ordinaires.

## Ressenti

- Au refiltrage, les anciennes lignes restent ; passé 300 ms elles pâlissent. Des barres de
  chargement seulement au premier chargement d'un détail.
- Les lignes montent à la première arrivée seulement. Ni un tri ni un filtre ne s'anime.
- Ce qui s'anime est l'habillage : menus, feuilles, recherche, bouton d'ajout. Tout s'arrête avec
  `prefers-reduced-motion`.
- L'en-tête reste en haut ; les lignes hors de l'écran ne sont pas peintes
  (`content-visibility`) ; la suite se charge à l'approche du bas.

## Pièges relevés

- htmx recopie le `style` d'un élément à identifiant quand il le remplace, ce que la CSP refuse :
  les largeurs de colonnes se posent sur le tableau, pas sur `#grid`.
- `main` et la barre de filtres ont chacun leur plan d'empilement : ils ne passent devant le dock
  que le temps qu'un menu est ouvert.

## Laissé de côté

Aperçu, Veille et Réglages ne sont pas des listes et gardent leur forme. Pas de préchargement au
survol : les pages sont revalidées à chaque fois (`ETag`), le gain serait mince.
