# Argonis en CI et à l'export

Deux façons de sortir les résultats d'Argonis : `argonis check` analyse un projet dans une CI,
sans serveur ; `argonis export` (et le lien de la page Failles) donne les constats du serveur
en CSV ou en JSON.

## `argonis check`

```sh
argonis check [dossier]                    # dossier de projet (par défaut : le dossier courant)
argonis check apps/api apps/web            # plusieurs projets d'un même dépôt, un verdict chacun
argonis check --image app.tar              # image enregistrée par `docker save app:tag -o app.tar`
```

Même chaîne que le serveur, sur une base temporaire effacée à la fin : inventaire (lockfiles,
manifestes, binaires Go ; pour une image, paquets système compris), correspondance OSV, KEV et
EPSS, priorité, pertinence et gestes. Le projet est traité comme du code que vous développez :
chaque faille pertinente est un geste possible. `node_modules` et `.git` sont ignorés (le lockfile
fait foi, et lui seul sait quelles dépendances sont de développement).

| Option | Effet |
|---|---|
| `--min urgent\|haute\|moyenne` | seuil de priorité qui fait échouer (par défaut `moyenne`) |
| `--kev` | n'échouer que sur une faille exploitée en vrai (catalogue KEV de la CISA) ; sans `--min`, à toute priorité |
| `--strict` | échouer aussi sur une faille sans correctif publié (aucun geste possible) |
| `--ignore GHSA-…,CVE-…` | écarter ces failles du verdict, sans les cacher (répétable) |
| `--ignore-file fichier` | fichier d'exceptions (par défaut `.argonis-ignore` du dossier analysé, s'il existe) |
| `--allow-empty` | accepter une analyse qui ne trouve aucun paquet |
| `--exposed` | le projet déployé est joignable d'Internet : +10 de priorité, comme une cible qui publie un port |
| `--baseline fichier` | n'échouer que sur les failles absentes de cette référence (voir plus bas) |
| `--write-baseline fichier` | écrire la référence : les failles pertinentes trouvées, désormais connues ; la commande réussit |
| `--format text\|json\|sarif\|codequality` | sortie (par défaut `text`) ; `codequality` : rapport Code Quality de GitLab |
| `--output fichier` | écrire la sortie dans un fichier ; le résumé texte reste dans le journal |
| `--all` | lister aussi le bruit (JSON, SARIF) |
| `--name nom` | nom du projet affiché |

**Codes de sortie** : `0` rien au-dessus du seuil, `3` au moins une faille bloquante, `1` pas de
verdict possible : option invalide, aucun paquet trouvé (mauvais dossier, lockfile non commité,
image sans paquets lisibles ; `--allow-empty` l'accepte), ou analyse incomplète. Une fiche OSV
non récupérée, ou une source de priorité injoignable (KEV, EPSS), donne `1` et jamais
« OK » : la faille manquante, ou sa priorité, aurait pu faire échouer. Pour se passer d'une
source, la désactiver (`ARGONIS_EPSS_URL=off`) ; `--kev` exige KEV.

**Ce qui fait échouer.** Une faille *pertinente*, au-dessus du seuil, et qui appelle un geste :
une version corrigée est installable, ou elle est exploitée en vrai (KEV). Une faille sans
correctif publié est listée « en attente d'un correctif » et ne bloque pas : une CI rouge doit
pouvoir repasser au vert. `--strict` rétablit l'échec sur toute faille pertinente. Une faille
rangée comme bruit (dépendance de développement, code non lié dans le binaire Go, autre
plateforme…) est comptée et listée avec `--all`, jamais bloquante.

**Exceptions.** Le fichier `.argonis-ignore` (à la racine du dossier analysé, ou du dossier
courant pour une image) écarte une faille du verdict, avec sa raison, relue en revue de code :

```
# identifiant     [expiration AAAA-MM-JJ]   raison (obligatoire)
CVE-2026-1111     2027-03-31                merge() n'est jamais appelé sur une entrée utilisateur
GHSA-xxxx-yyyy-zzzz                         faux positif : paquet de test embarqué par erreur
```

L'identifiant est celui de la fiche ou l'une de ses CVE. Une exception vaut jusqu'à sa date
incluse ; expirée, elle ne s'applique plus et la sortie le dit. Les failles écartées restent
listées : texte (« Écartées par une exception »), JSON (`ignored`, `expired_ignores`), SARIF
(`suppressions`, que GitHub montre comme écartées).

**Dépôt déjà endetté : la référence.** Pour adopter `argonis check` sur un dépôt qui a déjà
des failles, sans le laisser rouge ni tout écarter à la main : écrire une fois la référence,
la commiter, puis la donner à la CI.

```sh
argonis check apps/*/ --write-baseline .argonis-baseline.json   # une fois : les failles connues
argonis check apps/*/ --baseline .argonis-baseline.json         # en CI : seules les nouvelles font échouer
```

La référence est un JSON trié, lisible en revue : une entrée par faille pertinente et paquet de
chaque projet (le dossier relatif au dossier courant, `.` ou `apps/api`, ou `--name`). Elle
désigne la faille (sa fiche ou l'une de ses CVE) dans un paquet, sans sa version : une montée de
version encore vulnérable reste connue ; la même faille dans un autre paquet ou un autre projet
est nouvelle. Les failles connues restent listées : texte (« Déjà dans la référence : … à
résorber »), JSON (`known`, et `baseline_resolved` : celles qui ont disparu), SARIF
(`baselineState` : `new` ou `unchanged`). Quand des failles disparaissent, la sortie le dit ;
`--write-baseline` réécrit la référence, et le diff montre la dette qui baisse. Une référence
introuvable ou illisible donne le code `1`. Elle complète `.argonis-ignore` sans le remplacer :
une exception dit pourquoi une faille ne compte pas, la référence seulement qu'elle était là
avant.

**Le seuil.** La priorité vaut CVSS × 4, +30 si exploitée (KEV), jusqu'à +20 selon EPSS, +10 si
exposée. Sans exploitation connue ni exposition, `moyenne` (≥ 30) échoue dès une CVSS de 7,5 ;
`haute` (≥ 50) demande une faille exploitée ou très probablement exploitable ; `urgent` (≥ 70)
une faille exploitée et grave, ou exposée.

**Sorties.** Le texte donne les gestes (« Mettre à jour lodash 4.17.20 → 4.17.21 », la commande),
pas une liste de CVE ; un `!` marque ceux qui corrigent une faille bloquante, et les failles
bloquantes sans correctif publié (exploitées, ou toutes avec `--strict`) sont nommées. Le JSON
porte le verdict (`failed`, `blocking`), les gestes (`actions`), `waiting` (failles pertinentes
sans geste, une par faille et paquet, le même compte que le texte) et les constats (mêmes
colonnes que l'export). Le SARIF
2.1.0 se charge dans GitHub code scanning : une règle par faille (avec `security-severity`), un
résultat par paquet touché, en `error` s'il est au-dessus du seuil, `warning` sinon, `note` pour
le bruit (avec `--all`). Le rapport `codequality` est celui de GitLab
(`artifacts:reports:codequality`, toutes éditions) : un problème par faille pertinente et
paquet (le bruit avec `--all`), `critical` s'il est au-dessus du seuil (`blocker` s'il est
urgent), sinon `critical`, `major`, `minor` ou `info` selon la priorité ; une empreinte stable
(faille, paquet, emplacement, sans la version, comme la référence) permet à la merge request de
dire ce qui est nouveau ou résolu par rapport à la branche cible : une montée de version qui ne
corrige pas n'y apparaît pas comme une faille résolue et une nouvelle.

**Plusieurs projets.** Un dépôt qui porte plusieurs projets (`apps/api`, `apps/web`…) les
donne tous en une commande : `argonis check apps/api apps/web`, ou `apps/*/`. Chacun est
analysé à part, avec son nom (celui de son dossier), son fichier `.argonis-ignore` et son
verdict ; la commande échoue (code 3) si l'un d'eux dépasse le seuil. Le texte les met l'un
après l'autre, puis un bilan (« 1 projet sur 2 au-dessus du seuil : api ») ; le JSON est une
liste de résultats ; le SARIF une seule exécution, dont les emplacements disent le projet
(`apps/api/package-lock.json`), à publier en un envoi. Un projet qui ne peut pas être analysé
(aucun paquet, sans `--allow-empty`) n'empêche pas les autres : son erreur est écrite à la fin
et donne le code 1 si aucun autre projet ne dépasse le seuil. `--name` ne nomme qu'un projet.

Les sources se règlent comme sur le serveur : `ARGONIS_OSV_URL`, et `ARGONIS_KEV_URL=off` /
`ARGONIS_EPSS_URL=off` pour s'en passer (`--kev` exige KEV).

### GitHub Actions

Exemple complet : [`exemples/github-actions.yml`](exemples/github-actions.yml), à copier dans
`.github/workflows/argonis.yml`. Il analyse le dépôt à chaque push et chaque PR, publie le SARIF
dans l'onglet Security (même quand le seuil est dépassé) puis échoue si besoin. Pour une image,
construire puis `docker save` avant l'analyse (étape en commentaire dans l'exemple).

### GitLab CI

Exemple complet : [`exemples/gitlab-ci.yml`](exemples/gitlab-ci.yml), à copier dans
`.gitlab-ci.yml`. Le job installe une version épinglée (`ARGONIS_VERSION`, archive vérifiée par
`SHA256SUMS`, extraite hors du dépôt), analyse les projets de `PROJETS` (`.` par défaut) à
chaque merge request, sur la branche principale et en pipeline programmée, publie le rapport
Code Quality même en cas d'échec (la merge request montre les failles nouvelles et résolues),
et échoue au-dessus du seuil. Sur un dépôt déjà endetté, ajouter `--baseline` (commentaire
dans l'exemple). Pour un job par projet
plutôt qu'un seul, `parallel: matrix: [{PROJETS: [apps/api, apps/web]}]`.

## Export

```sh
sudo -u argonis argonis export --format csv > failles.csv    # les failles pertinentes (comme la page Failles)
sudo -u argonis argonis export --format json --all           # tout : bruit et constats écartés compris
sudo -u argonis argonis export --dossier client-a             # un dossier seulement (« - » : les cibles sans dossier)
```

**État de la flotte en Markdown** (`--format md`), à coller dans un ticket : la date (absolue),
ce que la flotte ou le dossier demande (gestes, urgents, failles pertinentes), une ligne par
machine (rôle, dernière nouvelle, gestes, contrôle d'intrusion), un résumé par dossier sans
`--dossier`, les gestes à faire avec leurs cibles et leur commande (25 au plus), ce qui attend
l'éditeur, les **décisions** en vigueur (risques acceptés, faux positifs, reports : justification,
échéance, date et auteur), ce qui a été **corrigé** sur la période (`--depuis 2026-10-01` ; par
défaut les trente derniers jours : failles pertinentes corrigées, avec la version qui les
corrige ; celles parties avec leur cible ou par un avis révisé sont comptées à part), et le lien vers À faire si `ARGONIS_DASHBOARD_URL` est réglé. Les noms venus de la
flotte sont échappés : ils ne cassent ni tableau ni mise en forme. Le dashboard donne le même
texte en bas de la page Projets (« État de la flotte en Markdown », restreint comme la page).

```sh
sudo -u argonis argonis export --format md --dossier client-a > etat-client-a.md
sudo -u argonis argonis export --format md --dossier client-a --depuis 2026-10-01   # un trimestre, pour un audit
```

**Pour un audit**, chaque constat exporté en CSV ou en JSON dit aussi où est sa cible et ce qui
a été décidé (ajoutés en fin de CSV, pour ne pas décaler les colonnes qu'un script lit par rang) :

| CSV | JSON | |
|---|---|---|
| `dossier` | `folder` | dossier de la cible (vide : aucun) |
| `cluster` | `cluster` | cluster Kubernetes du pod, ou dont la machine est un nœud |
| `etiquettes` | `labels` | étiquettes de la cible (`env:prod`…), séparées par une espace en CSV |
| `decision_note` | `decision_note` | justification de la décision de suivi (colonne `statut` / `status`) |
| `decision_echeance` | `decision_until` | fin d'un report (RFC 3339) |
| `decision_le` | `decision_at` | date de la décision (RFC 3339) |
| `decision_par` | `decision_by` | qui l'a prise : « passkey « nom » », « mot de passe », « appareil « nom » » (application desktop, son MCP compris) ou « accès local sans connexion » ; vide pour une décision antérieure à cette version |

| `geste`, `geste_statut`, `geste_note`, `geste_echeance`, `geste_decide_le`, `geste_decide_par` | `action_decision` (`{action_id, title, status, note, until, at, by}`, `null` sans décision) | la décision en vigueur sur le geste entier qui corrige le constat (« Reconstruire 16 projets » : risque accepté) ; elle ne change pas le statut du constat |

Les constats écartés ne sortent qu'avec `--all` (ou `all=1`, `dismissed=1` dans le dashboard). Les
décisions sur un geste entier figurent aussi en tête de « Décisions » dans l'état en Markdown.

Sur le principal, base ouverte en lecture seule. La sortie d'erreur donne la date de la dernière
analyse réussie, et prévient si elle a plus de deux jours ou s'il n'y en a jamais eu.

Le dashboard propose le même export sous la liste de la page Failles : les liens reprennent les
filtres affichés, dossier et étiquette compris (`dossier=`, `etiquette=` : le fichier est la liste
vue, même ouvert ailleurs), et, sur une page filtrée, l'état du dossier en Markdown
(`/projets/etat.md?dossier=…&depuis=AAAA-MM-JJ`). Une passkey limitée à un dossier n'exporte que
lui. `/failles/export?format=csv|json` accepte les filtres de la page (`q`,
`severity`, `priority`, `kev=1`, `relevance=all`, `dismissed=1`…) ; `all=1` prend tout.

Un Excel réglé en français attend des points-virgules et un fichier marqué UTF-8 : `--sep ';'`
(`sep=%3B` dans l'adresse, lien « CSV pour Excel » de la page) écrit les deux. Les autres CSV
(virgules par défaut, `--sep tab`) n'ont pas de marque BOM, que les scripts lisent mal.

Une ligne par constat (une faille sur un paquet d'une cible) : priorité et niveau, pertinence et
raisons, faille et CVE, sévérité, CVSS, KEV, EPSS, impact, étape, statut de suivi, cible, machine,
projet, paquet, version, version corrigée, emplacements, première détection, résumé, lien OSV.

Dans le CSV, une cellule qui commencerait par `=`, `+`, `-`, `@`, une tabulation ou un retour
chariot est précédée d'une apostrophe : un nom de paquet ou un résumé d'avis venu de l'extérieur
ne s'exécute pas comme une formule à l'ouverture dans un tableur. Le JSON garde les valeurs
telles quelles.
