# Connecteur de dépôts et PR Renovate : conception

Date : 2026-12-16. Statut : **approuvée** (décisions de l'utilisateur ci-dessous), en construction.

## Pourquoi

Argonis lit ce qui tourne, pas ce qui est écrit dans vos dépôts. Sur l'infra (`rhyzom-io/infra`, Flux + Renovate + OpenTofu + Ansible), ses actions sont donc fausses :

- Infisical : « manifeste appliqué à la main, `kubectl rollout restart` ». Dans le dépôt, la version est dans un `HelmRelease` (le chart `1.12.13` **et** le tag d'image `v0.167.23` des `values`), et Renovate a déjà une PR ouverte pour le tag (#457). Le bon geste est « fusionner la PR », pas une commande.
- Constat sur le terrain : l'hôte n'a **aucun** `ARGONIS_BUMP_REPOS`. Le moteur qui rattache une image ou un chart à son fichier (`internal/bump`, `store.Declared`) existe déjà mais ne reçoit aucun dépôt. Et même configuré, il ignore les PR que Renovate a déjà ouvertes, donc il proposerait de les refaire (`argonis bump apply --pr`).

## Objectif

1. **Déclarer des dépôts depuis les réglages** (connecteur GitHub), sans toucher aux fichiers d'environnement : un jeton, une liste de dépôts, des groupes (`org/*`).
2. **Connaître les PR Renovate ouvertes** de ces dépôts et les rattacher aux actions : « Fusionner la PR #457 » avec le fichier, la ligne, la version visée et ce qu'elle corrige.
3. Garder `argonis bump apply --pr` pour ce que Renovate ne fait pas, sans doublon avec une PR existante.

Réussite : sur l'infra connectée, l'action Infisical dit « fusionner la PR #457 (`flux/tooling/apps/infisical/helmrelease.yaml:25`) », sans commande kubectl ; une dépendance sans PR Renovate garde l'ancienne proposition.

## Hors périmètre (plus tard)

- Registries Docker et npm comme connecteurs de réglages (les identifiants de registre privé existent déjà : `registries.yaml`, `imagePullSecrets`).
- Ouvrir des PR pour ce que Renovate ne couvre pas (rebuild d'image maison, `k3s_version`, `apt`).
- Fusionner une PR, déclencher Renovate, plusieurs jetons (un par organisation), GitLab.
- Lire `renovate.json` pour signaler un composant « épinglé exprès » (cas `velero-plugin-for-aws`).

## Anti-objectifs

- Un jeton qui sort : jamais dans le HTML, l'API, le MCP, les journaux ni les erreurs.
- Un appel GitHub par action ou par page vue (limites de débit) : tout passe par un cycle du collecteur.
- Une PR « devinée » : le rattachement exige une correspondance de nom **et** de fichier, sinon l'action reste sans PR.

## Contraintes du dépôt à respecter

- Deux processus qui ne se parlent que par SQLite : le **collecteur** (root) interroge GitHub et écrit ; le **web** lit.
- Réglages : une entrée dans `settings.Fields`, prise en compte dans `Effective` et `valueOf` ; les variables `ARGONIS_*` restent les valeurs par défaut ; le collecteur publie la vue effective dans `meta.settings_view`.
- Champs d'API additifs seulement, documentés dans `docs/api.md`. CSP stricte, POST avec `HX-Request`.
- Pas de ligne d'attribution dans les commits ni les PR.

## Approches considérées

A. Argonis édite et ouvre toutes les PR (refait Renovate, éditeur par format). B. Argonis s'appuie sur Renovate seul (ne couvre pas rebuild, k3s, apt). **C. Mixte, retenue** : lier les PR Renovate, et garder l'ouverture de PR d'Argonis pour le reste. Cette conception ne construit que la première moitié de C.

## Conception

### 1. Réglages du connecteur

Groupe `connectors` (existant) :

| Clé | Type | Rôle |
| --- | --- | --- |
| `connectors.github_token` | Secret | jeton GitHub, lecture seule (contenus et pull requests : lecture). Aussi utilisé pour cloner les dépôts privés, comme `ARGONIS_GITHUB_TOKEN` aujourd'hui. |
| `connectors.repos` | List | dépôts à suivre, une entrée par ligne : `nom=url@branche` (syntaxe actuelle de `ARGONIS_BUMP_REPOS`) ou `github:org/*` (tous les dépôts non archivés de l'organisation, `nom` = nom du dépôt). |

`ARGONIS_BUMP_REPOS` et `ARGONIS_GITHUB_TOKEN` restent les valeurs par défaut ; un réglage enregistré les remplace (règle commune des réglages). Le collecteur relit les réglages avant chaque tour : plus de redémarrage. La page Réglages affiche un « Tester » du connecteur : jeton valide, dépôts lisibles, nombre de PR vues, avec un motif par échec (401, 404 « dépôt introuvable ou jeton sans accès », limite de débit).

### 2. PR Renovate

Une fois par cycle dédié aux PR (nouveau minuteur du `Bumper`, **1 h** par défaut, réglage `connectors.pr_interval`, distinct de `ARGONIS_BUMP_INTERVAL`), pour chaque dépôt GitHub :

1. Lister les PR ouvertes (`GET /repos/{o}/{r}/pulls?state=open`, une requête paginée, `ETag`/`If-None-Match` pour ne rien consommer quand rien n'a changé).
2. Ne garder que celles de Renovate : auteur `renovate[bot]` ou, pour un Renovate auto-hébergé (c'est le cas sur l'infra), branche `renovate/*`.
3. Pour chacune, lister ses fichiers (`/pulls/{n}/files`, seulement pour les PR nouvelles ou mises à jour) et lire dans le diff **les lignes de version modifiées**.
4. Rattacher à une dépendance connue du moteur `bump` (`Dep` : dépôt, fichier, nom, version actuelle) : même dépôt, même fichier, et la ligne modifiée est celle de la dépendance. Un nom seul, ou un fichier seul, ne suffit pas.

Table `repo_prs` : dépôt, numéro, titre, URL, branche, état (`open`, `draft`), fichier, ligne, version avant, version après, brouillon ou non, date de mise à jour, état des vérifications CI (succès, échec, en cours) quand il est disponible sans appel supplémentaire. Le collecteur la remplace entièrement à chaque cycle d'un dépôt (une PR fusionnée ou fermée disparaît).

### 3. Dans les actions

`ActionDecl` (le `declared[]` de l'API : où la version est écrite) gagne un champ additif `pr {number, url, title, to, ci}`. Les étapes d'une action avec PR deviennent :

1. « Fusionner la PR #457 : `infisical/infisical` v0.167.23 → v0.167.28 » (lien, fichier, ligne).
2. Si la version visée par la PR est **plus basse** que la dernière version connue du composant (`Latest`) : le dire (« une version plus récente existe »). Le lien avec les failles corrigées n'est pas calculable pour une image ou un chart ; seul le gain « jusqu'à N failles » de l'action est affiché.
3. Si la PR est en brouillon, en échec ou en conflit : le dire avant de proposer de fusionner.
4. Plus de commande `kubectl` ni de `argonis bump apply` pour cette dépendance ; Flux applique la fusion.

Sans PR rattachée : comportement actuel (`argonis bump apply … --pr`). Sans dépôt configuré : comportement actuel, avec une ligne ajoutée « aucun dépôt connecté : connectez-le dans Réglages pour voir le fichier et la PR ».

### 4. Interfaces

Dashboard : lien de la PR dans l'action et page Versions ; page Réglages : champs du connecteur et bouton de test. API : champ additif `pr` dans `declared[]` ; routes de réglages existantes pour le reste. MCP : `argonis_actions` le restitue tel quel (aucun nouvel outil).

## À la charge du constructeur

- Forme exacte de la liste `connectors.repos` dans le formulaire (une ligne par dépôt, validation, message d'erreur par ligne).
- Choix de l'API GitHub (REST suffit ; GraphQL possible pour grouper), pagination et gestion des limites.
- Heuristique d'extraction « avant → après » du diff d'une PR Renovate, pour les formats déjà gérés par `internal/bump/extract.go` (HelmRelease, Deployment, Kustomize, Terraform, Ansible, actions GitHub) ; un format inconnu laisse la PR sans rattachement, jamais une fausse correspondance.
- Tests : faux serveur GitHub (`httptest`) pour le test du connecteur et la synchronisation des PR ; table de rattachement sur des diffs réels de l'infra (PR #448, #457) ; jeton absent des sorties (API, HTML, journaux, erreurs).

## Mes choix (relecture du constructeur)

- Les lignes de diff ne suivent pas le clone (la base a pu avancer) : le rattachement se fait sur (même dépôt, même fichier, ancienne valeur = `Dep.Current`, même nom), la ligne n'est qu'indicative.
- `repo_prs` : une ligne par (PR, changement), pour les PR de groupe ; plusieurs PR sur une même dépendance sont toutes gardées, la plus pertinente (plus petite version ≥ `Latest`) est mise en avant.
- État des vérifications et conflit : requête GraphQL (`statusCheckRollup`, `mergeable`, `files`) ; pas d'`ETag`, donc un budget de débit à fixer (une requête par dépôt et par cycle).
- Les dépendances déclarées qui ont une PR sont indexées dans les actions même sans `Latest` (registre en échec).
- `Bumper` rechargeable : dépôts, jeton, intervalles relus avant chaque tour ; les lignes d'un dépôt retiré sont purgées.
- `argonis bump apply <dépôt>` lit les réglages effectifs (comme `runNotify`), pour retrouver les dépôts déclarés dans les réglages.

## Décisions de l'utilisateur

1. **Inclure** l'extraction des tags d'image écrits dans les `values` d'un HelmRelease (`image: {repository, tag}`) : sans elle le cas Infisical (PR #457) reste faux.
2. **Rattachement dépôt/fichier → cible** : automatique d'abord (nom et espace de noms de la HelmRelease Flux, sinon dossier de cluster dans le chemin), **et configurable** par un réglage (`connectors.repo_map`) donc modifiable depuis l'application desktop et le serveur MCP, qui lisent et écrivent les réglages génériquement. Une déclaration qu'on ne sait pas rattacher est présentée comme « plusieurs candidates ».
3. **PR fusionnées gardées 48 h**, état « fusionnée, en attente de déploiement » : pas de proposition d'ouvrir une PR en double.
4. **Deux jetons** : `connectors.github_token` (lecture : cloner, lister les PR) ; l'existant `ARGONIS_GITHUB_TOKEN` (écriture : `bump apply --pr`, mise à jour automatique) inchangé.
5. **Détection du déploiement** corrigée dans ce lot : les labels Flux, Argo CD et Helm sont sur la charge de travail (Deployment, StatefulSet, DaemonSet), pas sur le pod ; le collecteur doit les lire là.
6. Manifestes de `calebasse` : dépôt `rhyzom-io/calebasse` (applications) et `rhyzom-io/fluxcd-calebasse` (déploiement : Kustomize avec `images:` par overlay). Ils s'ajoutent à `connectors.repos` aux côtés de `rhyzom-io/infra`.

## Questions ouvertes (valeurs par défaut retenues)

1. **Où vivent les manifestes de `calebasse` et `consult`** (mongo, postgres, redis derrière le proxy Harbor) ? Si c'est un autre dépôt, il suffit de l'ajouter à `connectors.repos` ; sinon ces images restent sans fichier.
2. Un seul jeton couvre-t-il tous les dépôts (même organisation) ? Sinon, plusieurs jetons deviennent nécessaires (hors périmètre ici).
3. Les groupes `github:org/*` sont-ils voulus dès maintenant, ou la liste explicite suffit-elle ?
