# Bible de design Atlas — Argonis

Dec 18, 2026 · @Breval

Atlas est l’identité visuelle d’Argonis, un scanner de vulnérabilités de bureau. Le thème sombre est le thème principal. Une seule matière porte tout : le **carré tramé** (le métacarré). Ce document fixe ce qui est attendu de chaque écran, avec du pseudo-code pour les parties algorithmiques. La référence visuelle est le canevas [Atlas](https://claude.ai/artifact/WGTBdsLtK1RozCje9Faa7g), section H « Atlas Nuit ».

## Intention et principes

1. **Nuit d’abord.** L’app est utilisée surtout le soir. Le thème sombre est conçu en premier, le thème clair en découle.
2. **Visuel d’abord, aéré, propre.** Un écran répond à une question. On lit la réponse avant de lire un chiffre : une masse rouge, une lanterne allumée, un relief qui monte.
3. **Une matière : le métacarré.** Des carrés à angles vifs qui fusionnent quand ils partagent quelque chose. Pas de cercle, pas de courbe lissée, pas de flou.
4. **La trame dit le mouvement, pas le contour.** Le dithering Atkinson sert aux dégradés, aux fusions et aux apparitions. Les bords restent nets, d’un pixel.
5. **Le fond raconte l’état.** Le paysage en pixel art n’est pas un décor : l’heure, la brume, les lanternes portent chacune une information, une seule.
6. **La lisibilité passe avant l’effet.** Ce qui est derrière s’efface (opacité, désaturation) pour que ce qui est devant se lise. Contraste 4,5:1 minimum pour tout texte.

## Couleurs, rôles et contraste

Chaque couleur a un rôle, un seul. La gravité suit une rampe chaude (rouge → orange → jaune → vert), la lanterne est la seule couleur « lumière ». Contrastes mesurés sur le fond `#070A12` et sur une carte `#11151E`.

| Jeton | Valeur | Rôle | Contraste fond / carte |
| --- | --- | --- | --- |
| `bg` | `#070A12` | Fond de nuit | — |
| `s1` | `#0E1320` | Surface 1 (bandeaux) | — |
| `s2` | `#151B2B` | Surface 2 (champs) | — |
| carte | `#11151E` + filet `#1C2230` | Carte posée | — |
| `line` | `#1F2638` | Séparateurs | décor seul |
| `tx` | `#EEF0F5` | Texte principal | 17,4 / 16,0 |
| `t2` | `#B3B9C7` | Texte secondaire | 10,1 / 9,3 |
| `t3` | `#8C93A3` | Libellés, légendes | 6,4 / 5,9 |
| `crit` | `#FF6B5E` | Critique | 7,1 / 6,5 |
| `haute` | `#F59A4E` | Haute | 9,1 / 8,4 |
| `moy` | `#E9C46A` | Moyenne | 11,8 / 10,9 |
| `basse` | `#7FB08F` | Basse | 8,0 / 7,4 |
| `rang` | `#3A4256` | Rangée, ignorée | 2,0 : jamais pour du texte |
| `blue` | `#7C89FF` | Action, focus, sélection | 6,5 / 6,0 |
| `lan` | `#F3C15A` | Lanterne, action principale | 11,9 / 10,9 |

**Cases de la carte (métacarrés).** Les cases de la carte utilisent une version éteinte de la rampe, pour que le rouge critique soit la seule couleur vive : `rang #1C2333`, `basse #2A4437`, `moy #6B5A2C`, `haute #8A5232`, `crit #FF6B5E`.

**Boutons.** Principal clair `#E8EAF0` sur texte `#0B0E14` (16,1:1). Lanterne `#F3C15A` sur `#1A1608` (10,8:1). Secondaire transparent, filet intérieur 1 px `#2B3346`.

**Règles.**

- Une couleur ne porte jamais seule une information : la gravité a toujours un libellé ou un chiffre à côté.
- `rang` et `line` ne servent qu’aux surfaces et aux filets, jamais au texte.
- Au-dessus d’un paysage, le texte reste `tx` ou `t2`. Si ce n’est pas lisible, on atténue le paysage, jamais le texte.

## Typographie et chiffres

Deux familles : **Geist** pour le texte, **Geist Mono** pour tout ce qui est un identifiant ou une mesure (CVE, versions, commandes, scores, raccourcis, libellés en capitales).

| Usage | Taille | Graisse | Approche |
| --- | --- | --- | --- |
| Titre d’écran (bureau) | 46–60 px | 500–600 | −0,03 à −0,035 em |
| Titre de planche ou de section | 34 px | 600 | −0,03 em |
| Titre mobile | 30–34 px | 500–600 | −0,02 à −0,03 em |
| Titre de carte | 15 px | 600 | 0 |
| Texte courant | 12,5–15 px | 400 | 0 |
| Libellé en capitales (Mono) | 11 px | 400 | +0,08 em |
| Dock (bureau / mobile) | 13 / 11 px | 500, 600 actif | 0 |

**Règles.**

- Un identifiant CVE en titre s’écrit en Mono, grand, sans graisse forcée (500).
- Les scores s’écrivent à la française : `9,8`, `62 %` (espace fine avant %), dates `17 déc.`.
- Les chiffres qui se comparent dans une colonne sont en Mono, alignés à droite.
- Jamais de texte sous 11 px. Les libellés en capitales restent courts (deux à quatre mots).

## Le grain : 1 px, une seule taille

Tout l’écran partage une grille unique : **GRAIN = 1 px CSS**. Un pixel de trame, un pixel de paysage, un pas d’animation font la même taille partout, sur tous les écrans. On ne mélange jamais deux tailles de grain sur un même écran.

```js
const GRAIN = 1          // px CSS, partagé par tout le thème
// toute position de trame est calée sur la grille de l'écran, pas de l'élément :
const gx = Math.floor((elementX + x) / GRAIN)
// → deux éléments côte à côte ont des trames qui se raccordent
```

### Où va la trame (Atkinson)

| Oui, trame | Non, aplat ou filet net |
| --- | --- |
| Dégradés (ciel de carte, gravité, chemin d’exposition) | Bordures et contours : un filet de 1 px |
| Halos de lumière (lanterne, faille critique) | Ombres de cartes : aucune, ou ombre CSS douce pour le dock seul |
| Fusion animée de métacarrés (pont entre deux formes) | Voiles et modales : aplat translucide |
| Apparition d’une donnée (cinq paliers) | Cases de la carte au repos : bords nets |
| Front d’une barre de progression | Paysages et ciels : pixel art en aplats |
| Reflet d’un squelette de chargement | Texte, icônes, étiquettes |

**Test simple.** Si l’élément ne bouge pas et ne mélange pas deux valeurs, il n’a pas de trame.

**Élévation sans ombre.** Une carte se décolle par un filet intérieur de 1 px et une surface un cran plus claire : `box-shadow: 0 0 0 1px #1C2230; background: #11151E`. Rayons : 10 px pour une carte, 8 px pour un bouton ou un champ, 6 px pour une étiquette.

## Métacarrés

Un métacarré est un ensemble de rectangles qui fusionnent par un pont quand ils sont proches, comme des metaballs, mais en gardant des angles saillants parfaitement vifs. Seuls les angles rentrants (le creux entre deux formes) s’arrondissent. On l’utilise pour la carte des cibles, les gaufres, les barres fusionnées, le chemin d’exposition.

**Deux modes.**

- **Net (par défaut)** : au repos, le pont est coupé au seuil 0,5. Bords d’un pixel, aucun point isolé.
- **Doux (`soft: true`)** : pendant une fusion animée ou entre deux couleurs, le pont est tramé en Atkinson. C’est le seul endroit où la trame touche le bord d’une forme.

### Algorithme

```js
function metaSquares(rects, { k = 28, close = k / 2, blend = 18, soft = false }) {
  // 1. Union lisse des distances signées (SDF) de chaque rectangle
  for each pixel p in boîte(rects élargie de k):
    dist = +∞ ; nearest = null ; second = null       // second = le plus proche d'une AUTRE couleur
    for each r in rects:
      d = sdfRect(p, r)                               // < 0 dedans
      h = max(k - |dist - d|, 0) / k
      dist = min(dist, d) - h*h*k*0.25                // smooth-min polynomial
      suivre nearest / second selon d et r.fill

  // 2. Garder les angles saillants : fermeture morphologique de l'union exacte
  inside  = (sdf exacte <= 0)
  far     = edt(inside) >= close²                     // transformée de distance euclidienne
  allowed = edt(far)    >= close²                     // seul le creux entre formes est comblé

  // 3. Densité du pont (0..1), seulement là où l'union lisse ajoute de la matière
  for p not inside and dist <= 0 and allowed:
    depth = min(1, -dist / (k*0.25))
    near  = 1 - raw / (raw - dist)
    dens[p] = depth*0.45 + near*0.55

  on = soft ? atkinson(dens) : dens >= 0.5

  // 4. Passage de couleur à couleur : front droit (Tchebychev), parallèle aux bords
  for p filled with second != null:
    t = 0.5 + (cheb(nearest,p) - cheb(second,p)) / (2*max(blend, gap))
    owner[p] = (soft ? atkinson(t) : t >= 0.5) ? second : nearest

  // 5. Sortie : runs horizontaux par couleur → un <path> par couleur
  return pathsParCouleur(owner)
}
```

**Paramètres attendus.**

| Paramètre | Valeur | Effet |
| --- | --- | --- |
| `k` | 28 px | Portée de fusion : au-delà, deux formes restent séparées |
| `close` | `k / 2` | Rayon du creux comblé entre deux formes |
| `blend` | 18 px | Largeur du passage d’une couleur à l’autre |
| `cell` | 1 px | Toujours le GRAIN |
| `g` | groupe | Seules les formes d’un même groupe fusionnent (une famille, un serveur) |

**Règles.**

- Fusionner seulement ce qui partage quelque chose (même famille, même serveur, même chemin). Deux formes sans lien ne se touchent jamais.
- Calculer chaque groupe dans sa seule boîte, pas sur tout l’écran : c’est ce qui garde le rendu sous 1 s.
- Pas d’ombre sous les métacarrés. L’élévation passe par la couleur de surface.
- Mettre le résultat en cache tant que les rectangles ne changent pas. En animation, ne recalculer que le groupe qui bouge.

## Dégradés : trame Atkinson ou bandes

Il existe deux façons de passer d’une couleur à l’autre. La trame Atkinson pour les petites surfaces qui portent une information. Les bandes en aplat pour les grandes surfaces de fond, où une trame coûterait trop cher et ferait du bruit.

| Outil | Où | Coût |
| --- | --- | --- |
| `agrad` (Atkinson multi-teintes) | Barre de gravité, chemin d’exposition, vie d’une faille, halo | Un pixel par case, à garder sous \~400 × 200 px |
| `bands` (aplats en marches) | Ciels, fonds de cartes, brume | Quelques rectangles, gratuit |
| `dshadow` (halo tramé) | Lumière d’une lanterne, d’une critique | Calculé dans sa seule boîte |

### Diffusion d’erreur Atkinson à N niveaux

Atkinson ne diffuse que 6/8 de l’erreur : les zones très claires et très sombres restent pures, sans grain parasite. C’est ce qui donne le rendu net attendu.

```js
// fn(x, y) → 0..1, n = nombre de teintes - 1
function atkLevels(W, H, fn, n) {
  err = zeros(W + 4, H + 3)
  for y in 0..H-1, x in 0..W-1:
    v = fn(x, y) * n + err[x, y]
    q = clamp(round(v), 0, n)          // index de teinte
    L[x, y] = q
    r = (v - q) / 8                    // 1/8 à 6 voisins, 2/8 perdus
    err[x+1, y] += r ; err[x+2, y] += r
    err[x-1, y+1] += r ; err[x, y+1] += r ; err[x+1, y+1] += r
    err[x, y+2] += r
  return L
}

// dégradé linéaire, radial ou angulaire
agrad({ w, h, stops: ['#2A3756', '#7C89FF', '#FF6B5E'], angle: 0 })
// → regrouper les cases voisines de même teinte en runs horizontaux → un <path> par teinte
```

### Bandes en aplat (fonds)

```js
function bands({ w, h, stops, n = 12, ease = t => t }) {
  for i in 0..n-1:
    y0 = round(h * i / n) ; y1 = round(h * (i + 1) / n)
    u = ease((i + 0.5) / n) * (stops.length - 1)
    color = mix(stops[floor(u)], stops[floor(u) + 1], frac(u))
    rect(0, y0, w, y1 - y0, color)     // 'transparent' : on saute la bande
}
```

**Règles.**

- Choisir des teintes voisines (même famille, luminosité proche) : la trame entre deux couleurs très éloignées fait du bruit.
- Un ciel a 9 à 14 bandes, pas plus : on doit voir les marches.
- Le halo d’une lanterne : `dshadow({ spread: 22, strength: 0.7–0.75, gamma: 1.6 })`, coupé à l’intérieur de la forme qui l’émet.
- Jamais de `linear-gradient` CSS lisse, jamais de `filter: blur` sur une surface de contenu.

## Fonds et paysages en pixel art

Le fond est un pré japonisant en vrai pixel art : des aplats, des marches d’un pixel, de la trame seulement pour la brume et les halos. Il occupe tout l’écran, fixe derrière le contenu qui défile devant : le ciel en haut, les crêtes, l’étang et ses berges dans la marge laissée sous le titre-réponse (là où aucune carte ne les cache). Il est atténué de 28 % vers la couleur du ciel pour que le contenu passe devant. Il vit : l’heure, la saison et le temps le changent, des bêtes le traversent. Tout bouge par pas d’un pixel, et tout s’arrête sous `prefers-reduced-motion`, en mode sobre et quand l’onglet est caché.

### Le paysage

De loin vers près : le ciel (12 bandes), le soleil ou la lune, un mont enneigé au loin à droite, deux crêtes couvertes de pins (une pagode sur la seconde), l’étang qui prend le bas avec un torii debout dans l’eau et son reflet tremblé, des nénuphars, et une berge au premier plan, en U, basse au milieu et qui remonte sur les côtés. Sur la berge de gauche l’arbre de la saison, sur celle de droite un pin noir à plateaux, sur les deux les lanternes de pierre (tōrō).

### Grammaire du pré : ce qui dit un état

| Élément | Ce qu’il dit | Comportement |
| --- | --- | --- |
| Lanterne de pierre allumée | Un geste urgent à faire (plan d’action, priorité ≥ 70), une par geste, 12 au plus | Vacille (deux halos alternés) ; s’éteint quand le geste est fait. Quatre restent posées, éteintes, quand il n’y en a pas |
| Lucioles | Une collecte est en cours | S’arrêtent avec elle |
| Brume épaisse | Un serveur est muet | Deux bancs tramés qui montent avec les jours de silence ; elle remplace la brume du matin |
| Étoile filante (nuit), grue (jour) | Une faille vient d’être éteinte | Une fois |

### La vie du pré : ce qui ne dit rien

Ces éléments ne portent aucun état ; ils sont là pour que l’application respire. On ne leur prête jamais de sens, et ils ne remplacent jamais un élément de la grammaire.

| Élément | Règle |
| --- | --- |
| Ciel | L’heure locale réelle : nuit jusqu’à 5 h, aube à 6 h 30, jour de 9 h à 16 h, crépuscule à 18 h 30, nuit dès 20 h 30 ; palettes interpolées, redessiné chaque demi-heure. Le haut du ciel reste sombre, même à midi, pour le contraste du texte |
| Saison | Le mois : cerisier en fleurs et pétales au printemps, feuillage en été, érable rouge et feuilles en automne, branches nues, neige sur le mont et sur la berge en hiver ; pas de nénuphars ni de grenouilles en hiver |
| Temps | Tiré de la date et de la tranche de trois heures (le même pour tout le monde) : clair, nuageux, pluie (neige en hiver), brume le matin. La pluie et la neige sont des tuiles qui tombent en `steps()` |
| Lune | Sa vraie phase |
| Oiseaux, chauves-souris | Un vol de 1 à 5 oiseaux le jour, une chauve-souris la nuit ; deux images d’ailes |
| Grenouilles | Sur les nénuphars ; l’une saute de temps en temps vers un nénuphar libre, et fait un rond dans l’eau |
| Ronds dans l’eau | Quatre images ; beaucoup sous la pluie |

### Construction de la scène

`Atlas.scene(root, { urgent, running, fog, star, starSeed, hour, season, weather, ridges })` dans `atlas.js`. `hour < 0` prend l’heure réelle ; `season` et `weather` forcent la saison et le temps (pour essayer). Chaque plan est un `<canvas>` en pixels CSS (`surface`), les bêtes sont de petits canvas déplacés par `element.animate` en `steps()`.

```js
pal = palAt(hour)                                   // 4 palettes (nuit, aube, jour, crépuscule), mélange linéaire
atténuer(c) = mix(c, pal.sky[2], 0.28)              // tout ce qui est loin
nuit(c, k) = mix(c, pal.hills[1], k × (1 − lumière))   // les couleurs vives s’éteignent la nuit
crêtes : somme de 3 sinus arrondie au pixel → marches ; [base, amplitude, fréquence]
brume  : atkMask d’une bande, densité × sinus lents → points d’un pixel
lanterne de pierre : 7 × 11 px, fenêtre 3 × 3 couleur lanterne + 2 halos tramés (dshadow 18 et 12)
```

**Animation du fond.** Défilement horizontal en `steps()` d’un pixel, jamais de translation sous-pixel :

```css
@keyframes drift { to { transform: translateX(-1280px) } }
.nuages { animation: drift 300s steps(1280) infinite }   /* 1 px par pas */
.brume  { animation: drift 600s steps(1280) infinite }
@media (prefers-reduced-motion: reduce) { .scene * { animation: none } }
```

**Règles.**

- Le contenu ne pose jamais de texte sur une crête très contrastée : abaisser la crête, ou augmenter `fade`.
- Les étoiles sont sombres (`#C3C8D6`, `#8E95AA`, `#636A80`) pour ne pas concurrencer le texte ; la pluie et la neige sont à 55 % d’opacité.
- Une seule couleur vive dans le paysage : le vermillon du torii, éteint la nuit.
- Une scène de 1280 × 800 se calcule en \~200 ms. Elle ne se recalcule qu’à la demi-heure, au redimensionnement ou quand son état change.

## Composants, états et couches

Les composants ont des bords nets et des états lisibles sans couleur seule. La trame n’apparaît que lorsque quelque chose avance ou arrive.

### États d’interaction

| État | Rendu attendu |
| --- | --- |
| Repos | Surface + filet intérieur 1 px |
| Survol | Anneau CSS : `0 0 0 1px #070A12, 0 0 0 2px var(--couleur-du-bouton)` |
| Focus clavier | `outline: 2px solid #7C89FF; outline-offset: 2px`, toujours visible |
| Erreur de champ | Filet 1 px `crit` + message en texte sous le champ |
| Désactivé | Texte `t3`, surface inchangée, `aria-disabled` |

### Composants

- **Bouton** : hauteur 40 px (36 en dense), rayon 8 px. Trois variantes : clair, lanterne, secondaire.
- **Étiquette de gravité** : pastille pleine de 6 px + libellé + score, rayon 6 px, filet 1 px. Jamais la couleur seule.
- **Interrupteur** : piste plate, curseur carré, état écrit à côté pour les lecteurs d’écran.
- **Champ** : rayon 8 px, filet 1 px qui passe à `blue` au focus.
- **Progression** : piste plate `#1E2538`, partie faite en aplat, **front tramé** sur les derniers pixels. On voit qu’elle avance sans qu’elle bouge en continu.
- **Squelette** : lignes plates, un reflet tramé qui passe en 12 pas, à la largeur exacte des vraies lignes. Au premier chargement seulement.
- **Liste qu’on refiltre** : les anciennes lignes restent en place ; passé 300 ms elles pâlissent et un front avance au-dessus. Une réponse rapide ne fait rien clignoter.

### Apparition d’une donnée

Une donnée qui arrive se densifie en cinq paliers de trame, sans fondu d’opacité.

```js
const PALIERS = [0.15, 0.35, 0.55, 0.75, 1]       // densité de la trame
function appear(el, durée = 400) {
  for (i, d) of PALIERS:
    à t = i * durée / 5 : el.mask = atkinsonMask(el.bbox, d)  // même trame que l'écran
  reduce-motion → afficher d'un coup
}
// en CSS : animation-timing-function: steps(5, end)
```

### Couches

| Niveau | Nom | Usage |
| --- | --- | --- |
| 0 | À plat | Fond, paysage |
| 1 | Posée | Cartes, tableaux |
| 2 | Levée | Survol, aimant |
| 3 | Élevée | Tiroir, menu |
| 4 | Flottante | Palette ⌘K, dialogue |
| 5 | Au-dessus | Toast, glisser |

**Voiles.** Le second plan passe sous un aplat translucide : `rgba(5, 7, 13, 0.62)` derrière une modale. Il s’efface, ce qui est devant se lit, et on sait encore où l’on est. Pas de flou, pas de voile tramé.

**Tiroirs et feuilles.** Le tiroir glisse depuis le bord en 240 ms `cubic-bezier(.3, 0, .2, 1)`. Sur mobile, la feuille monte du bas avec une poignée et un lien de retour en pastille.

## Navigation : le dock en verre

La navigation est un dock flottant en bas de l’écran, en verre dépoli doux. C’est la seule surface qui a une ombre (CSS, douce) et un flou d’arrière-plan.

|  | Bureau | Mobile |
| --- | --- | --- |
| Taille | 660 × 64 px, centré, 24 px du bas | 356 × 64 px, 16 px du bas |
| Rayon dock / item | 22 / 15 px | 24 / 18 px |
| Items | Logo · Aperçu, À faire, Historique, Projets · ⌘K, Alertes, Réglages | Aperçu, À faire, Historique, Réglages, Plus |
| Item | 48 px de haut, icône 14 + libellé 13 px | 52 px de haut, icône 16 au-dessus du libellé 11 px |

```css
.dock {
  border-radius: 22px;
  background: rgba(18, 24, 40, .58);
  backdrop-filter: blur(14px) saturate(1.5);
  box-shadow:
    inset 0 0 0 1px rgba(190, 202, 240, .14),   /* filet clair 1 px */
    inset 0 1px 0 rgba(255, 255, 255, .08),     /* reflet du haut */
    0 10px 30px rgba(0, 0, 0, .45),
    0 2px 6px rgba(0, 0, 0, .3);
}
.dock a[aria-current="page"] { background: rgba(238, 240, 245, .94); color: #070A12; font-weight: 600 }
```

**Règles.**

- L’item actif porte `aria-current="page"` et une pastille claire pleine : on le voit sans la couleur.
- Les séparateurs sont des filets de 1 px `#262E40`, décoratifs (`aria-hidden`).
- Le badge d’alerte est un carré de 6 px `crit`, et le libellé accessible dit le nombre (« Alertes, 1 nouvelle »).
- Pas de grain tramé sur le verre, pas d’ombre tramée. Le contenu de la page garde 96 px libres en bas pour ne jamais passer sous le dock.
- Sans `backdrop-filter` (navigateur ancien), monter l’opacité du fond à 0,9.

## Graphiques angulaires

Pas de courbe lissée, pas d’arc. Des marches, des diagonales à 45°, des cadres. Le trait dit la valeur, la trame Atkinson dit la masse.

| Graphique | Remplace | Lecture |
| --- | --- | --- |
| Relief en marches | Histogramme, aire | Une marche par demi-point de CVSS. Trait plein en haut, masse tramée dessous, plus rouge quand c’est plus grave |
| Ligne à 45° | Courbe | Horizontales, verticales, diagonales à 45°. Points carrés, aire tramée sous la ligne |
| Anneau carré | Donut, camembert | Les parts suivent le périmètre d’un carré depuis le coin haut-gauche, de la plus grave à la moins grave |
| Gaufre fusionnée | Nuage de points | Une case par faille. Les cases d’une même famille fusionnent : on lit trois masses, pas 152 points |
| Barres fusionnées | Barres empilées | Gravités bout à bout. Là où deux gravités se touchent, la trame les mélange |
| Jauge en paliers | Jauge circulaire | 24 marches montantes. Atteintes : pleines. À venir : trame fantôme |

### Ligne à 45°

```js
// transforme une polyligne quelconque en segments H, V et 45°
function angPts(pts) {
  out = [pts[0]]
  for each (x0, y0) → (x1, y1):
    dx = x1 - x0 ; dy = y1 - y0
    a = min(|dy|, dx)                    // part faite en diagonale
    if dx - a > 0: out.push([x0 + dx - a, y0])       // palier horizontal d'abord
    out.push([x1, y0 + sign(dy) * a])                // diagonale à 45°
    if |dy| > dx: out.push([x1, y1])                 // reste en vertical
  return out
}
```

### Anneau carré

Chaque pixel de l’anneau prend sa position sur le périmètre (les coins se partagent en diagonale : aucune part ne déborde sur sa voisine). Les parts se suivent sans espace ; là où deux gravités se touchent, la trame Atkinson les mélange sur 18 px au plus (le tiers de la plus petite des deux).

```js
function squareRing(cx, cy, size, thickness, parts, gap = 2) {
  P = 4 * size ; total = sum(parts.value)
  a = 0
  for (value, color) of parts:           // triées de la plus grave à la moins grave
    b = a + value / total * P
    // découpe [a + gap/2, b - gap/2] sur les 4 côtés, sens horaire depuis le haut-gauche
    for each side overlapping: rect épais de `thickness`, couleur `color`
    a = b
}
```

**Règles.**

- Les points de donnée sont carrés, les axes et les grilles sont des filets de 1 px.
- Les libellés de valeur sont en Mono et dans le graphique, pas dans une légende lointaine.
- Un graphique a toujours une alternative texte (tableau ou phrase) pour les lecteurs d’écran.

## Mouvement et animation

Le mouvement explique ce qui change : une forme qui arrive, deux formes qui se rejoignent, un panneau qui s’ouvre. Il reste court et calé sur la grille. Tout s’arrête sous `prefers-reduced-motion: reduce`.

### Courbes

| Nom | Courbe | Durée | Usage |
| --- | --- | --- | --- |
| Palier | `steps(5, end)` | 400 ms | Une trame qui se densifie |
| Sortie | `cubic-bezier(.2, .8, .2, 1)` | 180 ms | Survol, menu qui s’ouvre |
| Standard | `cubic-bezier(.3, 0, .2, 1)` | 240 ms | Panneau, tiroir, onglet |
| Entrée | `cubic-bezier(.4, 0, 1, 1)` | 140 ms | Ce qui part : fermer, ranger |
| Ressort | `linear(…)` généré, k 260, c 14 | 640 ms | Fusion, aimant, carte qui se pose |

### Ressort en CSS `linear()`

```js
function spring(k, c, frames) {          // masse 1, pas de 1/60 s
  x = 0 ; v = 0 ; out = []
  repeat frames: a = -k*(x - 1) - c*v ; v += a/60 ; x += v/60 ; out.push(x)
  return out
}
const ease = 'linear(' + spring(260, 14, 48).map(v => v.toFixed(3)).join(', ') + ')'
// réglages nommés : Ferme k 320 c 34 · Souple k 170 c 16 · Rebond k 260 c 9
```

### Aimant

Quelques boutons d’action principale (pas plus d’un ou deux par écran) sont attirés vers le pointeur quand il passe à moins de 80 px, de 4 px au plus. **Jamais une carte ni un bloc de texte** : un texte qui bouge ne se lit plus.

```js
on pointermove(p):
  d = distance(p, centre)
  target = d < 80 ? clamp((p - centre) * (1 - d/80) * 0.075, -4, 4) : 0
chaque frame:                            // ressort amorti, s'arrête quand il est au repos
  v = v * 0.74 + (target - x) * 0.2 ; x += v
  si |target - x| + |v| < 0.05 : x = target, arrêter la boucle
reduce-motion → aimant coupé
```

**Flottement.** Éléments en apesanteur (cartes de démo, lucioles) : ±5 px sur 3 à 7 s, en `steps()` d’un pixel. Respiration de la lanterne : échelle 1 → 1,12 en 4 pas.

**Règles.**

- Pas de fondu d’opacité pour faire apparaître une donnée : on densifie la trame.
- Rien ne clignote plus de 3 fois par seconde.
- Les animations de fond (nuages, brume, lucioles) tournent en `steps()` pour rester sur la grille et peu coûteuses.

## Mobile

Le mobile garde la même matière et la même grille de 1 px. Il change la composition, pas le langage.

- **Largeur de référence** : 390 px. Marges latérales d’environ 20 px.
- **Haut d’écran** : date et heure en Mono, titre-réponse (« 3 critiques à traiter »), une ligne de contexte, puis le paysage en bandeau.
- **Carte des cibles** : les métacarrés gardent leur taille de case ; c’est le nombre de cases visibles qui baisse.
- **Listes** : une ligne = une pastille de gravité, l’identifiant en Mono, la cible en `t3`, le score aligné à droite. Lignes de 56 px au moins.
- **Rangées à faire défiler** : la dernière carte est coupée exprès, pour montrer qu’on peut faire défiler.
- **Feuilles** : elles montent du bas, avec une poignée et un retour en pastille « ← Aperçu ».
- **Dock** : quatre items, icône au-dessus du libellé, 16 px du bas, voir la section du dock.
- **Cibles tactiles** : 44 × 44 px au moins, y compris pour la cloche et le retour.

## Accessibilité

L’accessibilité est une contrainte de design, pas une passe finale. Chaque effet a une solution de repli.

- [ ] **Contraste** : texte ≥ 4,5:1, gros titres et icônes utiles ≥ 3:1. Mesuré sur la surface réelle, paysage compris.
- [ ] **Vrais éléments** : `<button>` pour une action, `<a href>` pour une navigation, `<nav aria-label>` pour le dock.
- [ ] **Focus visible** partout : anneau `#7C89FF` de 2 px, décalé de 2 px.
- [ ] **Cibles tactiles** ≥ 44 × 44 px.
- [ ] **Couleur jamais seule** : gravité = pastille + libellé + score ; état actif = pastille + `aria-current`.
- [ ] **Mouvement réduit** : sous `prefers-reduced-motion`, paysage figé, aimant coupé, apparitions instantanées, ressorts remplacés par un fondu court ou rien.
- [ ] **Décor muet** : paysage, trames et halos en `aria-hidden="true"`. Ce que le paysage dit (nombre de critiques, serveur muet) est aussi écrit dans la page.
- [ ] **Graphiques** : `role="img"` + `aria-label` qui dit la conclusion, et un tableau ou une phrase équivalente.
- [ ] **Clavier** : ⌘K ouvre la palette, Échap ferme tiroirs et modales, le focus revient à l’élément d’origine.

## Interdits, options et pistes

### À ne jamais faire

- Mettre de la trame sur une bordure, un contour, une ombre de carte ou un voile.
- Mélanger deux tailles de grain sur un même écran, ou poser une trame qui ne tombe pas sur la grille de l’écran.
- Utiliser un dégradé CSS lisse, un `blur` sur du contenu, une ombre portée floue sur une carte.
- Arrondir un angle saillant de métacarré ou faire fusionner deux formes sans lien.
- Dessiner des cercles, des arcs ou des courbes de Bézier dans un graphique.
- Allumer une lanterne, une luciole ou une brume sans état réel derrière.
- Poser du texte sur une zone de paysage contrastée sans l’atténuer.
- Faire apparaître une donnée par un fondu d’opacité.
- Utiliser `rang` ou `line` pour du texte, ou la couleur seule pour dire une gravité.
- Ajouter du rouge vif ailleurs que pour une critique.

### Optionnel, selon le contexte

- **Thème clair** : même matière sur papier `#F7F7F4`, grain de papier à 6 %, voiles `rgba(247, 247, 244, .6)`. Le dock en verre n’y est pas encore décliné.
- **Heure réelle** : le ciel suit l’heure locale, ou une heure fixée dans les réglages.
- **Fond figé** : un réglage « paysage immobile » en plus de `prefers-reduced-motion`.
- **Autres trames** : Bayer, cluster, void-and-cluster existent dans la bibliothèque. Atkinson reste la trame par défaut ; une autre ne s’utilise que pour un effet nommé et isolé.
- **Métacarré doux au repos** : la carte des cibles l’utilise (`k` 18, `blend` 10) : les ponts entre cases et les passages d’une gravité à l’autre sont tramés, les bords extérieurs restent nets.

### Pistes à explorer

- Le paysage comme écran de veille de l’app, lisible de loin.
- Une météo du parc : averse pendant un rapprochement en cours, éclaircie quand la carte est à jour.
- Des transitions entre écrans par fusion de métacarrés (la carte d’une faille naît de sa case sur la carte).
- Le rendu des métacarrés et des scènes dans un worker ou un canvas, pour descendre sous 100 ms.

### Questions ouvertes

- Le dock remplace-t-il aussi la barre du haut sur les écrans clairs ?
- ~~Le comportement du pré au-delà de N critiques~~ : tranché, la lanterne suit les gestes urgents et non les critiques (un serveur ordinaire en compte des dizaines, un cluster des milliers : une lanterne par critique restait toujours allumée).
