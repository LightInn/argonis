# Argonis Desktop : tout est un tableau

Refonte complète de l'interface d'Argonis Desktop. Le client réseau (`argonis-client`), le serveur
MCP, la mise à jour et l'installation restent ; l'interface est réécrite.

## Intention

Chaque vue est **la projection d'une même chose : un tableau de données que l'on filtre**. Un seul
datagrid, un seul moteur de filtres, un seul panneau de détail, un seul bouton d'action. Ce que l'on
apprend sur une vue vaut pour toutes.

Priorités, dans cet ordre quand elles se contredisent : **sécurité**, **sobriété** (CPU, mémoire,
taille du binaire), **UX** (vitesse ressentie, un écran = une question, aucune surprise au clic,
tout se trouve).

## Approches envisagées

- **A, retenue** : un socle sans egui (colonnes typées, filtres ET/OU, tri, presets), puis les
  composants, puis les vues ; bascule à la fin. Coût : rien de visible avant la bascule.
- **B** : convertir vue par vue. Deux styles cohabitent et la structure existante reste.
- **C** : grille sur `egui_extras`. Plus court, mais épinglage, réordonnancement et animations
  resteraient approximatifs.

## Les vues

| Vue | La question à laquelle elle répond | Une ligne = | Presets |
|---|---|---|---|
| À faire | Que faire maintenant ? | un geste du plan | À faire, Urgent, PR prêtes, Décidés, Entretien, Tout |
| Failles | Qu'est-ce qui est vulnérable, et où ? | un constat | Pertinentes, Urgentes, Exploitées, Corrigeables, Nouvelles, Bruit, Écartées, Tout |
| Journal | Qu'est-ce qui a changé ? | un évènement | 7 jours, Traitées, Apparues, Décisions, 30 jours, Tout |
| Intrusions | Se passe-t-il quelque chose d'anormal ? | un signal ou un accès à relire | À traiter, À relire, Signaux, Tout |
| Machines | Tout est-il surveillé ? | une cible (les machines en tuiles) | Toutes, Exposées, Avec critiques, Hôtes |
| Réglages | Comment se comporte ce poste ? | un réglage ou un serveur appairé | Tout, Serveurs, Affichage, Application |

- Le titre de chaque vue est la **réponse** (« 2 gestes urgents à faire »), pas le nom de la page.
- Un clic sur une ligne ouvre toujours la même chose : le **panneau** à droite, avec le détail et
  les actions possibles sur cette ligne.
- L'appairage est l'état vide de l'application, et une entrée de la barre de gauche.

## Le tableau

- **Colonnes** : typées (texte, nombre, date, booléen, choix, étiquettes), triables, filtrables,
  redimensionnables, réordonnables (glisser l'en-tête), masquables, épinglables à gauche. La
  disposition est gardée par vue dans `settings.json`.
- **Lignes** : hauteur fixe par vue, seules les lignes visibles sont dessinées. Sélection au clic de
  la case, à l'espace, à Maj+clic ; clavier `↑↓`, `Entrée`, `Échap`.
- **Filtres** : un arbre de règles (`champ opérateur valeur`) reliées par ET ou OU, imbricable. La
  barre montre une puce par règle ; le mode avancé montre l'arbre. Une recherche libre s'ajoute en ET.
- **Presets** : un preset est un filtre et un tri nommés. Les presets d'origine sont en lecture
  seule ; toute combinaison s'enregistre comme preset personnel, sur ce poste.
- **Tri et filtrage locaux** : le client charge tout ce que le serveur a (constats par pages de
  5 000, journal par pages de 500, avec des plafonds de 50 000 et 5 000 lignes). Le résultat filtré est recalculé seulement quand les données,
  le filtre ou le tri changent.

## Vitesse ressentie et états

- **Squelettes** : dessinés par la même grille, avec les mêmes largeurs, la même hauteur de ligne et
  une forme par type de cellule. Rien ne bouge quand les données arrivent.
- **Actualisation** : les données restent affichées ; seul un filet en haut de la vue le dit. Les
  requêtes d'un rafraîchissement partent en parallèle.
- **Vide** : deux messages distincts, « rien ici » (avec ce qui le remplira) et « rien ne passe ces
  filtres » (avec le bouton qui les retire).
- **Erreur** : sans données, un écran qui dit quoi faire et propose de réessayer ; avec des données,
  un bandeau au-dessus du tableau qui les date. Jamais de squelette sans fin ni de nouvel essai en
  boucle.
- **Autres** : appareil en attente (code à comparer), refusé, révoqué, accès limité à un dossier,
  serveur trop ancien, certificat changé.
- **Chaque action dit ce qu'elle fera** avant le clic (libellé verbe, phrase de conséquence, raccourci)
  et ce qu'elle a fait après (avis).

## Thème

Atlas (voir `docs/design/atlas.md` et `desktop/docs/theme-atlas.md`) reste : nuit, Geist, gravité
seule en couleur vive, angles vifs. La trame sert aux squelettes et à l'arrivée des données ; les
métacarrés au bouton flottant, aux tuiles au-dessus d'un tableau et à l'appairage. Le paysage, le
dock, la carte et le mode sobre disparaissent ; « Réduire les animations » reprend le dernier.

## Sécurité

Acquis à garder : TLS 1.3 seul, certificat épinglé, échange de clés X25519MLKEM768, ni redirection
ni proxy, clé age post-quantique en fichier 0600, liens `https` seulement.

À ajouter :

1. Taille des réponses bornée (API et flux de mise à jour).
2. Mise à jour : HTTPS imposé jusqu'au bout des redirections ; signature Ed25519 du manifeste,
   exigée dès que la compilation porte la clé publique (`ARGONIS_UPDATE_KEY`).
3. Textes venus du serveur ou des avis nettoyés (contrôles, marques d'écriture bidirectionnelle)
   avant affichage, copie et notification.
4. Une commande copiée est exactement celle qui est montrée.
5. `notify-send` : arguments après `--`, balisage neutralisé.

## Sobriété

- Budgets actuels tenus : 15 000 Ko de binaire, 370 / 490 crates ; viser en dessous de l'existant.
- Une seule grille et un seul moteur, sans code recopié par vue (appels dynamiques, pas de
  généricité par type de ligne).
- Aucun redessin au repos : les animations et les squelettes sont les seuls à demander des images.

## Non-objectifs

Édition de cellules et poignée de recopie ; cache des données sur disque (des failles en clair sur
le poste) ; changement de l'API du serveur ; thème clair.
