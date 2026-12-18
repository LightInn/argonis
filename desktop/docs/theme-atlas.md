# Thème Atlas (sombre)

Le thème d'Argonis Desktop. La référence commune à toutes les interfaces d'Argonis (dashboard
web, desktop) est la bible de design, `design.md` à la racine du dépôt : ce document en dit
l'application dans egui, jeton par jeton. En cas d'écart, la bible l'emporte.

Il remplace la céramique et la gelée de la version précédente.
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
| `BG` | `#070A12` | fond de nuit (bible `bg`) |
| `NAV` | `#0E1320` | bandeaux (bible `s1`) |
| `PANEL` | `#11151E` | cartes (bible « carte ») |
| `CARD` / `FIELD` | `#151B2B` | champs, menus (bible `s2`) |
| `CARD_HI` | `#181E2E` | survol d'une carte, contrôle levé |
| `INSET` | `#0B0F19` | creux, pistes |
| `BORDER` | `#1C2230` | filet de carte |
| `CONTROL_BORDER` | `#2B3346` | filet de contrôle, bouton secondaire |
| `BORDER_HI` | `#3A4256` | filet survolé |
| `DIVIDE` | `#1F2638` | séparation entre deux lignes (bible `line`) |
| `TEXT` | `#EEF0F5` | texte (bible `tx`) |
| `SUB2` | `#B3B9C7` | texte secondaire (bible `t2`) |
| `SUB` | `#8C93A3` | libellés, légendes (bible `t3`) |
| `MUTED` | `#3A4256` | pistes, marques éteintes, jamais du texte (bible `rang`) |
| `PRIMARY` | `#7C89FF` | action, focus, sélection (bible `blue`) |
| `ON_PRIMARY` | `#070A12` | texte sur le bleu |
| `DOCK` / `DOCK_ON` | verre `#0F131F` à 84 % / `#E8EAF0` | le dock, son onglet actif |

Gravités (les mêmes partout : pastilles, carte, graphiques) :

| Gravité | Jeton | Valeur |
| --- | --- | --- |
| Critique | `ROSE` | `#FF6B5E` |
| Élevée | `ORANGE` | `#F59A4E` |
| Moyenne | `GOLD` | `#E9C46A` |
| Faible | `SAGE` | `#7FB08F` |
| Rangée / inconnue | `STONE` | `#3A4256` |
| Lanterne | `LANTERN` | `#F3C15A` |
| Corrigé, en ligne | `GREEN` | `#7FB08F` (le vert de la rampe) |

Les cases de la carte prennent la rampe éteinte (`MAP_*`, `theme::map_cell`) : rien à faire `#1C2333`, basse `#2A4437`, moyenne `#6B5A2C`, haute `#8A5232`, critique `#FF6B5E` ; le rouge critique y est la seule couleur vive. Les couleurs de gravité ne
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
- Rayons : cartes 10, boutons et champs 8, pastilles 6 (bible). **Les metasquares n'ont jamais de rayon.**
- Contrôles : 32 px (barre du haut), 34 px (formulaires). Lignes de tableau : 44 px.
- Les cartes sont plates : fond `PANEL`, filet `BORDER` de 1 px, pas d'ombre portée. Les seuls
  reliefs de l'interface sont l'ombre tramée des metasquares et l'ombre du dock.

## 5. Navigation

- **Le dock en verre** (bible, « Navigation ») : posé en bas, au centre, à 24 px du bord ;
  60 px de haut, rayon 20, verre `DOCK` avec un filet `DOCK_LINE` et la seule ombre portée de
  l'application. Les onglets *Vue d'ensemble · Failles · Historique · Intrusions · Projets*
  (icône et libellé ; icône seule sous 900 px), l'onglet actif en aplat clair `DOCK_ON`, texte
  en nuit ; puis la recherche (⌘K) et les réglages. Chaque page garde sous elle la place du dock.
- **Barre du haut** (56 px, c'est aussi la barre de titre de la fenêtre) : la marque, le projet
  ouvert (un menu qui liste les projets, « Tous les projets » et « Ajouter un projet »), à
  droite le champ « Rechercher, aller à… ⌘K », les réglages et les boutons de la fenêtre. En
  mode sobre, les onglets y reviennent, en sélecteur segmenté plat, et le dock disparaît.
- Pas de rail. Touches : `1` à `5` les onglets, `,` les réglages, `Ctrl+K` la palette, `F5`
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

## 7. Le pré de nuit

Le portage de la grammaire de la bible (« Fonds et paysages en pixel art ») dans
`ui/landscape.rs` : **un élément, un sens**, rien d'allumé sans état réel.

- Grain de 1 point, une seule taille. Ciel en neuf bandes plates, crêtes en aplats avec ombre et
  liseré, halos des lanternes en trame Atkinson (carré, distance de Chebyshev).
- **Le ciel dit l'heure** : palettes crépuscule (18 h 30), nuit, aube (6 h 30), interpolées ;
  l'image ne change qu'une fois par heure. La lune reste à droite et glisse avec la nuit.
- **Une lanterne par faille critique ouverte**, 24 au plus, posée sur la crête du milieu.
- **Des lucioles** pendant une collecte, **de la brume** quand une machine se tait (une traînée
  de plus par jour de silence, sept au plus). Nuages et étoiles ne disent rien.
- Le pré ne s'affiche qu'en bandeau (vue d'ensemble), dit ce qu'il montre en infobulle, et
  s'éteint avec le réglage « Paysage » ou le mode sobre.

## 8. Mouvement

- Survol : 120 ms. Changement d'onglet : les blocs entrent l'un après l'autre (55 ms d'écart),
  par un fondu et 6 px de montée. Pas de ressort, pas de rebond.
- Les metasquares s'animent seulement quand une donnée change de sens (deux carrés qui
  fusionnent à l'appairage). Jamais en boucle.
- « Réduire les animations » coupe tout, sans rien perdre d'autre.

## 8 bis. Mode sobre

Le réglage « Mode sobre » (Réglages → Affichage, ou `ARGONIS_SOBER=1` au lancement) rend
l'application prévisible, légère et discrète, pour un poste d'entreprise : ni pré, ni animation,
ni carte décorative, ni dock flottant (les onglets reviennent, plats, dans la barre du haut). Les
chiffres, les phrases, les tableaux et les jauges qui portent une donnée restent. Le dashboard web
a le même mode (réglage serveur `display.sober`, ou ⌘K « Mode sobre » pour un navigateur).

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
