# Thème Atlas (sombre)

Le thème d'Argonis Desktop. La référence commune aux interfaces d'Argonis est la bible de design,
`docs/design/atlas.md` : ce document en dit l'application dans egui. En cas d'écart, la bible
l'emporte.

## 1. Principes

1. **Tout est un tableau.** Une seule grille, une seule barre de filtres, un seul panneau de détail,
   un seul bouton flottant.
2. **Angles vifs, fusions tramées.** Une forme seule est un rectangle exact ; deux formes proches
   se rejoignent par un pont tramé.
3. **La couleur forte est réservée à la gravité.** Le bleu marque la sélection et le focus.
4. **Rien ne saute.** Un squelette a la forme, la taille et les proportions de ce qu'il annonce.
5. **Rien ne bouge au repos.** Seuls une animation en cours ou un chargement demandent des images.

## 2. Couleurs

Les jetons sont dans `ui/theme.rs` : fond de nuit `BG`, surfaces `PANEL`, `CARD`, `CARD_HI`,
filets `BORDER` et `DIVIDE`, textes `TEXT`, `SUB2`, `SUB`, action `PRIMARY`. Gravités, les mêmes
partout : critique `ROSE`, élevée `ORANGE`, moyenne `GOLD`, faible et corrigé `SAGE`.

Une couleur de gravité ne sert jamais à décorer : un bouton n'est pas rouge parce qu'il est
important, sauf s'il détruit (oublier un serveur).

## 3. Typographie

**Geist** pour le texte et les titres, **Geist Mono** pour les identifiants, les versions et les
raccourcis (SIL Open Font License, dans `assets/fonts`). La question d'une vue est en petit, sa
réponse en titre.

## 4. Grille

En-tête collé en haut, lignes de hauteur fixe par vue (44 à 52 points), case de sélection puis
colonnes. La colonne épinglée reste à gauche au défilement horizontal. Seules les lignes visibles
sont dessinées.

## 5. Navigation

Barre du haut (c'est la barre de titre) : la marque, le serveur ouvert et l'état de sa connexion,
« Chercher ou agir ». À gauche, les six vues puis les serveurs ; sous 960 points, les icônes seules.

## 6. Metasquares

Un metasquare est un rectangle aux angles vifs qui fusionne avec ses voisins proches. Le rendu est
calculé sur le processeur (`ui/meta.rs`), puis posé comme une texture sans lissage.

1. **Forme.** Chaque rectangle donne une distance signée exacte. Les rectangles d'un même groupe
   s'unissent par une union lisse de portée `k` : à moins de `k / 2`, ils se rejoignent.
2. **Angles vifs.** Le résultat est recoupé par une fermeture morphologique de l'union exacte, de
   rayon `k / 2` : seuls les ponts et les angles rentrants se remplissent.
3. **Trame.** Les pixels ajoutés par la fusion sont tramés par diffusion d'erreur Atkinson. Les
   formes sont pleines.
4. **Deux couleurs.** Entre deux formes de couleurs différentes, le passage suit un front droit,
   tramé de la même façon.

La fusion veut dire quelque chose ; on ne fusionne jamais pour décorer :

| Où | Ce qui fusionne |
| --- | --- |
| Bouton flottant | les actions qui sortent du bouton |
| Tuiles au-dessus d'un tableau | les cases d'une même machine |
| Appairage | ce poste et le serveur, quand la session chiffrée s'établit |

Le dashboard web applique la même règle à sa frise : les colonnes d'un même jour fusionnent.

La trame sert aussi à l'arrivée des données (un voile de Bayer qui se dissipe) et au reflet en
paliers des squelettes.

## 7. États

- **Chargement** : le squelette de la vue, dessiné par la même grille.
- **Actualisation** : les données restent affichées.
- **Vide** : « rien ici » et « rien ne passe ces filtres » sont deux messages distincts.
- **Erreur** : sans données, un écran qui propose de réessayer ; avec, un bandeau qui les date.
- **Accès** : en attente, refusé, révoqué, limité à un dossier, serveur trop ancien.

## 8. Mouvement

Survol : 120 ms. Panneau et bouton flottant : montée courte, sans rebond marqué. « Réduire les
animations » montre l'état final, sans rien perdre d'autre.
