# Changelog — Argonis (serveur)

## [0.10.0] - 2026-12-19

### Nouveautés

- **Secondaires :** l'inventaire part par lots (la machine apparaît tout de suite, chaque lot reçu est acquis) et un tour en échec est signalé au principal, qui en affiche la raison. Depuis la section Machines du dashboard, chaque secondaire se scanne, se redémarre et se met à jour sans SSH (`ARGONIS_REMOTE_CONTROL=false` pour couper). Nouvelle commande `argonis restart` et bouton Redémarrer dans les réglages ; un service qui tourne encore sur un binaire remplacé est signalé.

### Corrections

- **Projets :** les dépendances de développement d'un projet PHP (`require-dev` de `composer.json`) sont bien reconnues comme telles ; elles étaient jusqu'ici ignorées.
- **Secondaires :** l'empreinte du certificat du principal est contrôlée à chaque connexion, reprise de session TLS comprise. **Ligne de commande :** une erreur s'affiche comme un journal structuré (`msg=argonis erreur="…"`).
- **Performance :** binaire 30 % plus léger (52 → 36 Mo) : seuls les extracteurs d'OSV-SCALIBR utilisés sont embarqués, plus ses détecteurs et enrichisseurs jamais appelés. Le dashboard tient plus de deux fois moins de mémoire au repos (environ 190 → 80 Mo pour 75 000 constats, et la mémoire d'un recalcul est rendue au système) : un constat partage les informations de sa cible, de sa faille et de son paquet au lieu de les recopier, et les dessins de la vue d'ensemble et des failles lisent les constats sans les copier (une page alloue 3 Mo au lieu de 107). La vue d'ensemble et le plan d'action sont calculés avec les constats, avant la première visite (650 → 10 ms).

## [0.9.0] - 2026-12-18

### Nouveautés

- **Dashboard :** le pré occupe tout l'écran, une lanterne par geste urgent (au lieu d'une par critique, toujours allumées), Réglages revient dans le dock, la carte des cibles et l'anneau de gravité sont tramés et l'anneau ne déborde plus aux coins.
- **Dashboard :** le pré devient un paysage japonisant vivant : le ciel suit l'heure réelle (aube, jour, crépuscule, nuit), la saison colore l'arbre, le temps change toutes les trois heures (pluie, neige, brume du matin), avec un mont enneigé, un torii dans l'étang, des lanternes de pierre, des oiseaux, des chauves-souris et des grenouilles.

### Corrections

- **Dashboard :** les cartes du plan d'action ne suivent plus le pointeur (seul le bouton « Voir les correctifs » le fait, à peine) ; la carte des cibles s'anime : les cases de chaque projet se rejoignent à l'arrivée, se lèvent au survol et s'écartent de temps en temps.
- **Dashboard :** le mode sobre devient brutaliste : une police, du noir et blanc, le rouge seulement pour les critiques, des filets pleins à la place des cartes, une barre de mots en haut à la place du dock.
