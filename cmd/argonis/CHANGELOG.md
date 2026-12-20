# Changelog — Argonis (serveur)

## [0.11.1] - 2026-12-20

### Corrections

- **Démarrage :** ouvrir une base à jour n'y écrit plus rien. Le dashboard (et `argonis update`, `export`…) ne pouvait pas démarrer tant que le collecteur écrivait (« database is locked »), et restait injoignable après une mise à jour. Le collecteur attend aussi le verrou une minute au lieu de perdre des fiches.
- **Mise à jour :** `argonis update` et `argonis restart` vérifient que chaque service tient après son redémarrage. Un dashboard qui ne repart pas pendant que le collecteur occupe la base est relancé dans le bon ordre, sans intervention ; sinon la commande dit quel service ne tient pas et quel journal lire.

## [0.11.0] - 2026-12-20

### Nouveautés

- **Plan d'action :** une image suivie par un tag flottant (`latest`, `stable`…) est comparée au registre par son condensat : une fois retéléchargée, « mettez à jour vers 1.37.5 (vous avez latest) » disparaît, et le geste ne revient (« Retélécharger l'image … ») que si le tag désigne une image plus récente que celle qui tourne. Une ressource Coolify qui lance l'image d'un éditeur (build pack « Docker Image », service d'un compose) n'est plus prise pour un projet à reconstruire. Chaque geste dit combien des failles qu'il corrige vous concernent (`relevant` dans l'API) ; ceux qui ne corrigent que du bruit passent en dernier, comme entretien, et l'accueil titre sur les gestes à faire plutôt que sur les critiques sans correctif.

  **Bruit :** une faille que l'équipe sécurité de Debian classe « sans importance » pour son paquet est rangée avec cette raison, sauf exploitée en vrai.

  **Secondaires :** le secondaire se signale au principal avant son premier inventaire, et tente de suivre la version du principal après un tour en échec. Pour une machine silencieuse, le principal dit ce qu'il en sait et quoi faire (`hint` dans l'API, dashboard, alerte) : version trop ancienne pour signaler ses échecs, service vivant mais sans envoi, aucun contact depuis l'enregistrement. L'analyse d'une image est bornée à vingt minutes : une image qui ne finit pas est notée en erreur et ne retient plus le reste du tour.
- **Dashboard :** l'interface est recentrée sur ce qu'il y a à faire. L'aperçu montre les gestes urgents avant tout le reste et ne garde que deux dessins (la carte des cibles, la courbe des failles à traiter) ; les graphiques décoratifs et les paragraphes d'explication disparaissent des pages Aperçu, À faire (ex-Correctifs) et Failles. Le dock range les pages d'abord, puis la recherche, les alertes et les réglages au bout. **Réglages :** les onglets disent ce qu'ils contiennent (Machines, Apparence, Version d'Argonis), le second interrupteur « valeur du serveur » est remplacé par un lien « revenir à la valeur d'origine » affiché seulement sur un réglage modifié, et une machine secondaire se supprime depuis l'onglet Machines (enregistrée deux fois, remplacée) : ses cibles et sa clé partent avec elle.

### Corrections

- **Dashboard :** les graphiques ne virent plus au noir après une navigation par le dock (la lecture des couleurs se perdait quand la page était remplacée). **Plan d'action :** la commande d'un geste « Retélécharger l'image » ne double plus le tag (`docker pull image:latest`).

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
