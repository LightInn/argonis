# Thème Atlas (sombre)

Le thème d'Argonis Desktop. Il remplace la céramique et la gelée de la version précédente.
Les maquettes sont dans le canevas « Argonis Desktop — refonte », colonne **D · Atlas**. Elles
sont en clair ; l'application est en sombre, mais les règles ci-dessous valent pour les deux.

Atlas mélange trois pistes :

- **la Mosaïque** pour la structure : une carte à coordonnées (G02, J05…) qu'on parcourt au
  clavier, une case par cible ;
- **le Bocal** pour le mouvement, mais en carrés : les *metasquares* ;
- **le Pré** pour l'habillage : un paysage en pixel art, en bandeau et en sourdine.

L'ensemble doit faire **professionnel, aéré, sobre**, comme un outil de grande entreprise. Rien
d'enfantin : pas de personnages, pas de rebond, pas de couleur gratuite.

## 1. Principes

1. **Angles vifs, fusions tramées.** Une forme seule est un rectangle exact. Deux formes trop
   proches se rejoignent par un pont tramé (Atkinson), dense contre les formes, clairsemé vers
   le bord.
2. **La fusion veut dire quelque chose.** Même paquet, même île, même jour, même cause. On ne
   fusionne jamais pour décorer.
3. **Une couleur forte par écran, réservée à la gravité.** L'outremer marque la sélection et
   l'action principale ; tout le reste est en gris chauds.
4. **Le paysage reste en bandeau.** Il ne porte qu'une information à la fois (une lanterne par
   faille critique) et ne passe jamais derrière du texte courant.
5. **Pas de barre latérale.** Trois onglets en haut, ⌘K / Ctrl+K pour aller partout, les flèches
   pour la carte.
6. **Beaucoup d'air.** On préfère une ligne de moins à une colonne serrée.

## 2. Couleurs (sombre)

| Jeton | Valeur | Rôle |
| --- | --- | --- |
| `BG` | `#0E1013` | fond de la fenêtre |
| `PANEL` | `#15181C` | cartes |
| `CARD_HI` | `#1D2126` | survol d'une carte, contrôle levé |
| `INSET` | `#0B0D10` | champs, creux, pistes |
| `BORDER` | `#23272D` | filet de carte |
| `CONTROL_BORDER` | `#2F343B` | filet de contrôle |
| `BORDER_HI` | `#454B53` | filet survolé |
| `DIVIDE` | `#1C2025` | séparation entre deux lignes |
| `TEXT` | `#ECEEEA` | texte |
| `SUB2` | `#C3C7C0` | texte secondaire fort |
| `SUB` | `#8E948C` | légendes, une ligne au plus |
| `MUTED` | `#4D534C` | pistes, marques éteintes (jamais du texte) |
| `PRIMARY` | `#5B6CFF` | outremer : sélection, focus, action principale |
| `ON_PRIMARY` | `#FFFFFF` | texte sur l'outremer |

Gravités (les mêmes partout : pastilles, carte, graphiques) :

| Gravité | Jeton | Valeur |
| --- | --- | --- |
| Critique | `ROSE` | `#F0564A` |
| Élevée | `ORANGE` | `#F09A4C` |
| Moyenne | `GOLD` | `#E2BE55` |
| Faible | `SAGE` | `#8DB397` |
| Rangée / inconnue | `STONE` | `#3A4047` |
| Lanterne | `LANTERN` | `#F3C15A` |
| Corrigé, en ligne | `GREEN` | `#5DBB8A` |

Une case de carte sans faille pertinente prend `TILE` (`#22272D`). Les couleurs de gravité ne
servent jamais à décorer : un bouton n'est jamais rouge parce qu'il est important.

## 3. Typographie

- **Geist** (texte, titres, chiffres) et **Geist Mono** (identifiants, coordonnées, versions,
  raccourcis). SIL Open Font License, dans `assets/fonts`.
- Titres de page : Geist SemiBold 30/36, approche −0,5. Titre héros : 38/44.
- Corps : Geist 14/20. Légendes : 12/16. Sur-titres : Geist Mono 11/16 en capitales, approche
  +0,8, couleur `SUB`.
- Un identifiant (CVE, GHSA, coordonnée de case, version) est **toujours** en Geist Mono.
- Les chiffres vedettes sont en Geist SemiBold, jamais en capitales.

## 4. Espace, rayons, hauteurs

- Échelle : 4 / 8 / 12 / 16 / 24 / 32 / 48. Les pages gardent 40 px de chaque côté et ne
  dépassent pas 1320 px de large.
- Rayons : cartes 10, contrôles et pastilles 4. **Les metasquares n'ont jamais de rayon.**
- Contrôles : 32 px (barre du haut), 34 px (formulaires). Lignes de tableau : 44 px.
- Les cartes sont plates : fond `PANEL`, filet `BORDER` de 1 px, pas d'ombre portée. Le seul
  relief de l'interface est l'ombre tramée des metasquares.

## 5. Navigation

- **Barre du haut** (56 px, c'est aussi la barre de titre de la fenêtre) : la marque, le projet
  ouvert (un menu qui liste les projets, « Tous les projets » et « Ajouter un projet »), au
  centre un sélecteur segmenté *Vue d'ensemble · Failles · Projets*, à droite le champ
  « Rechercher, aller à… ⌘K », les réglages et les boutons de la fenêtre.
- Pas de rail. Touches : `1` `2` `3` les onglets, `,` les réglages, `Ctrl+K` la palette, `F5`
  actualiser, `Échap` ferme un détail.
- Sur la carte : les flèches déplacent la sélection d'une case, `Entrée` ouvre ses failles.

## 6. Metasquares

Un metasquare est un rectangle aux angles vifs qui fusionne avec ses voisins proches. Le rendu
est calculé sur le processeur, en pixels de **1 point**, puis posé comme une texture filtrée au
plus proche (pas de lissage). Le module est `ui/meta.rs`.

1. **Forme.** Chaque rectangle donne une distance signée exacte (euclidienne). Les rectangles
   d'un même groupe s'unissent par une union lisse polynomiale de portée `k` : deux rectangles
   à moins de `k / 2` l'un de l'autre se rejoignent.
2. **Angles vifs.** Le résultat est recoupé par une *fermeture* morphologique de l'union exacte
   (rayon `k / 2`) : les angles saillants restent exacts, seuls les angles rentrants et les
   ponts se remplissent. Jamais de corne sur un angle.
3. **Trame.** Les pixels ajoutés par la fusion (ponts, congés) ont une densité : 45 % la
   profondeur dans la fusion, 55 % la proximité d'une forme. Ils sont allumés par diffusion
   d'erreur **Atkinson**. Les formes elles-mêmes sont toujours pleines.
4. **Deux couleurs.** Quand deux formes de couleurs différentes fusionnent, la couleur passe de
   l'une à l'autre par la même trame, sur un **front droit** (distance de Tchebychev : le front
   reste parallèle aux bords, sans lentille dans les angles), centré sur la jonction, large de
   `blend` px (18 par défaut) ou de tout le pont s'il est plus large. Dans un pont large, le
   passage reste dans le pont ; quand les formes se touchent, chacune ne prête que `blend / 2`
   px à sa voisine. Cases de carte : `blend` = 8. Barres empilées et frises : 28 à 32.
5. **Ombre.** Une forme qui flotte (île, bloc de chemin, carré d'appairage) projette son
   masque décalé de 8 à 14 px vers le bas, tramé au quart en Atkinson, couleur `#000000` à
   55 % sur le fond sombre.
6. **Groupes.** Seules les formes d'un même groupe fusionnent. Le groupe porte le sens : le
   paquet (bande des failles), le serveur (île), la cause (empilement de la priorité).

Usages :

| Écran | Metasquares |
| --- | --- |
| Vue d'ensemble | la carte des cibles (une île par machine ou projet), la frise des 30 jours |
| Failles | la bande : une colonne par faille, hauteur = priorité, un bloc par paquet |
| Une faille | l'empilement de la priorité, le chemin d'exposition, la vie de la faille |
| Projets | une île par serveur ; un pont tramé = des failles en commun |
| Appairage | deux carrés qui fusionnent quand la session chiffrée s'établit |
| Réglages | les aperçus d'apparence |

## 7. Paysage pixel

- Pixels de 4 points, ordonnés (Bayer 4×4) pour le ciel et les collines : c'est le seul
  endroit où les gros pixels sont voulus.
- Nuit : ciel `#0F141B` → `#18202A`, crêtes `#1F2933`, collines `#22302A` → `#2E4236`, forêt
  `#1B2A22`, lanternes `LANTERN` avec un halo tramé.
- Une lanterne par faille critique, posée au pied des arbres. Zéro critique : aucune lanterne,
  et quelques étoiles.
- Le paysage ne s'affiche qu'en bandeau (vue d'ensemble, appairage) et s'éteint avec le
  réglage « Paysage ».

## 8. Mouvement

- Survol : 120 ms. Changement d'onglet : les blocs entrent l'un après l'autre (55 ms d'écart),
  par un fondu et 6 px de montée. Pas de ressort, pas de rebond.
- Les metasquares s'animent seulement quand une donnée change de sens (deux carrés qui
  fusionnent à l'appairage). Jamais en boucle.
- « Réduire les animations » coupe tout, sans rien perdre d'autre.

## 9. Composants

- **Bouton principal** : fond `TEXT`, texte `BG` (sobre, très lisible). **Secondaire** : fond
  `PANEL`, filet `CONTROL_BORDER`. **Fantôme** : texte seul. **Destructif** : texte `ROSE`
  sur fond `PANEL`.
- **Pastille de gravité** : carré plein de 8 px, puis le libellé. Pas de fond rouge sous du
  texte.
- **Sélecteur segmenté** : piste `INSET`, segment actif `CARD_HI` et filet `BORDER_HI`.
- **Interrupteur** : rectangle 36×20 sans rayon, curseur carré.
- **Tableau** : en-tête en Geist Mono capitales, lignes de 44 px séparées par `DIVIDE`, ligne
  sélectionnée teintée d'outremer avec un liseré de 3 px à gauche.
- **Palette ⌘K** : une boîte de 560 px sous le haut de la fenêtre, un voile noir à 60 %.

## 10. À ne pas faire

- Des formes arrondies dans les graphiques, ou un dégradé lisse entre deux couleurs.
- Une couleur de gravité sur un élément qui n'en parle pas.
- Un paysage derrière un tableau, ou plus d'une information portée par le paysage.
- Une fusion entre deux formes qui n'ont rien en commun.
