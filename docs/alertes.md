# Alertes et rapport

Peu de messages, seulement quand on peut agir maintenant, et un rapport chaque semaine pour savoir qu'Argonis veille. Cette page dit aussi comment se calcule la priorité, et ce que surveille la veille.

## Priorité

![Constats triés par priorité](images/priorite.png)

Les constats sont triés par **priorité** (0 à 100) :

| Signal | Points |
|---|---|
| Gravité CVSS × 4 (à défaut de score, une valeur selon le niveau) | jusqu'à 40 |
| Faille du catalogue **KEV** : exploitée en conditions réelles | +30 |
| **EPSS** : probabilité d'exploitation dans les 30 jours (plein à 50 %) | jusqu'à +20 |
| Cible **exposée** : port public ou domaine Coolify | +10 |
| Criticité de la cible : **critique** ou `env:prod`, **faible** ou `env:test` | +10 ou −15 |

Niveaux : **urgent** à partir de 70, **haute** à 50, **moyenne** à 30, **basse** en dessous. Une faille critique sur une base interne passe ainsi après une faille haute exploitée sur une application publique. Les filtres « priorité » et « exploitées (KEV) » du dashboard s'appuient dessus.

Le catalogue KEV (lu sur le [miroir GitHub officiel de la CISA](https://github.com/cisagov/kev-data)) et les scores EPSS des CVE présentes sont actualisés une fois par jour par le collecteur. Une source injoignable est signalée dans le dashboard sans bloquer l'analyse. Chaque source se coupe (`off`) dans **Réglages › Connecteurs** ou par sa variable ([Variables](variables.md)).

## Alertes

L'assistant d'installation demande où les envoyer et envoie un message de test. Elles se règlent ensuite depuis **Réglages › Alertes** ou l'application desktop, sans redémarrer : Discord, Slack, ntfy ou webhook JSON (préfixe facultatif `discord:`, `slack:`, `ntfy:`, `json:`). `ARGONIS_WEBHOOKS` dans `/etc/argonis/collector.env` reste possible, et les destinations ajoutées dans le dashboard s'y additionnent. `sudo argonis notify test` envoie un message d'essai à chaque destination.

Après chaque analyse, chaque destination reçoit **un message** qui liste les failles nouvelles au-dessus du seuil **sur lesquelles vous pouvez agir** : une version corrigée est publiée, ou la faille est exploitée en vrai sur une cible exposée (réduire l'exposition en attendant). Une alerte par faille, ou par geste qui en corrige plusieurs ; 10 au plus, puis « et N autres ». Une faille sans correctif n'alerte pas tant qu'il n'y a rien à faire ; elle est signalée le jour où le correctif sort.

```
ARGONIS [9.8/10] #RCE - perso / blog
Exécution de code à distance dans le module X
https://argonis.exemple.fr/vulns/CVE-2026-1234 (ouverte)
```

- `[9.8/10]` : score CVSS de la faille. Sans CVSS (avis Debian, paquet malveillant), la priorité d'Argonis ramenée sur 10 (priorité 76 : `[7.6/10]`), comme pour une base ouverte ; `?` si ni l'un ni l'autre.
- `#TAG` : l'impact. `#EXPOSITION` base ouverte sur Internet (ci-dessous), `#RCE` perte de contrôle du projet, `#TAKEOVER` prise de contrôle (contournement d'authentification, élévation de privilèges), `#CLIENT` attaque des clients du site (XSS, paquet malveillant, vol de session ou de cryptomonnaie), `#DB` base de données (injection), `#LEAK` fuite de données, `#CORRUPTION` corruption (écriture de fichiers ou de mémoire), `#BLACKOUT` interruption de service (déni de service, plantage), `#VULN` sans catégorie identifiée. C'est une **heuristique sur le texte de la fiche** : elle titre et trie, elle n'écarte jamais une faille.
- `projet` : la cible touchée (« projet / application » Coolify, sinon le nom du conteneur ou de l'hôte), `a, b +3` quand plusieurs.
- Le lien ouvre la fiche du dashboard (versions touchées, version corrigée, où elle vous touche). Sans **Adresse du dashboard** (`ARGONIS_DASHBOARD_URL`), il pointe vers osv.dev.
- `(statut)` : `alerte` annoncée sans CVE pour l'instant (avis de sécurité, paquet malveillant), `ouverte` CVE publiée sans correctif, `patchée` un correctif existe.

**Peu d'alertes.** Un message ne part que si la faille est pertinente, au-dessus du seuil, **et** qu'elle est exploitée en vrai (KEV) ou exposée, **avec** un correctif publié (ou, sans correctif, exploitée sur une cible exposée). Une faille grave mais ni exploitée ni exposée attend la maintenance : elle est dans le dashboard, pas dans votre poche. Au plus **un message par jour** et par destination : le reste est regroupé dans le suivant, sauf une faille exploitée **et** exposée, qui part tout de suite. Les nouvelles versions d'images et de charts ne déclenchent jamais de message (page *Mises à jour*).

Une faille n'est signalée qu'une fois par destination, **même si elle apparaît sur une autre cible** (nouvel environnement, pod de plus), sauf si sa priorité monte d'un niveau (par exemple quand elle entre dans le catalogue KEV). Une destination en panne est réessayée à l'analyse suivante. Le bruit ([pertinence](failles.md#ce-qui-est-masqué--la-pertinence)) n'alerte pas.

**Une alerte par geste.** Les failles se rangent sous le geste du plan d'action qui les corrige. Une mise à jour d'image qui corrige cent failles nouvelles fait **une** alerte (« Mettre à jour l'image nginx : corrige 100 failles nouvelles, dont CVE-… (exploitée) »), au même format, avec le score et l'impact de la plus grave. Son lien mène au geste lui-même dans À faire (`/correctifs#…`, la ligne s'ouvre). L'alerte d'un geste de dépendances nomme les paquets à monter et leur version cible, comme la première étape du geste : « Monter log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) : corrige 2 failles nouvelles, dont GHSA-… (exploitée) » (trois paquets au plus, puis « et 4 autres » ; les fichiers tombent si la ligne dépasse 160 caractères). Un geste déjà annoncé n'est pas réannoncé quand une faille de plus s'y ajoute : seulement s'il devient plus pressant (une faille exploitée, un niveau de plus), ou s'il revient après avoir été fait. Les clients JSON reçoivent `gesture` (l'identifiant du geste) sur ces alertes.

**Base ouverte sur Internet.** Une base ou un cache joignables d'Internet se font voler ou chiffrer contre rançon sans aucune faille : leur geste « Fermer … à Internet » alerte de lui-même, une fois par machine et par service, au même format.

```
ARGONIS [10.0/10] #EXPOSITION - db1
Fermer Redis à Internet sur db1 (port 6379 ouvert, sans mot de passe). N'importe qui y entre : fermez-la maintenant.
https://argonis.exemple.fr/correctifs#expose-db1-host-redis-redis-server (à fermer)
```

Le score est la priorité du geste sur 10 : `10.0` sans mot de passe ni authentification (ce message part tout de suite, comme une faille exploitée et exposée), `9.0` pour une base protégée (elle attend le message du jour). Une faille exploitée sans correctif sur cette base part avec son geste, pas à part. Restée fermée plus d'un jour puis rouverte, la base alerte de nouveau ; un redémarrage ou une courte panne ne la fait pas réannoncer. Une décision prise sur ce geste (en cours, reporté, risque accepté) qui tombe ne la réannonce pas non plus : elle l'a déjà été. Jamais d'alerte pour une exposition déclarée interne (étiquette `exposition:interne`), ni pour une exposition « à vérifier » (machine sans adresse publique), ni pour un geste décidé. Les clients JSON reçoivent `tag` `EXPOSITION`, `status` `à fermer` et `gesture` (l'identifiant du geste, aussi dans `id`), sans `cves` ni `package`.

**Décisions.** Un geste décidé (en cours, reporté, risque accepté) n'alerte plus, jusqu'à ce que sa décision tombe ([Décider d'un geste entier](failles.md#décider-dun-geste-entier)).

**Par dossier.** Le menu « Pour » à côté de l'adresse d'une destination la réserve aux failles d'un dossier ; `https://… dossier=client-a` dans `ARGONIS_WEBHOOKS` fait de même ([Dossiers et étiquettes](dossiers.md)).

**Autres alertes.** Les mêmes destinations reçoivent `#PREANNONCE`, `#SILENCE` et `#RETOUR` (veille, ci-dessous), `#INTRUSION` ([Détecter une intrusion](intrusions.md)) et `#ACCES` ([Sécurité de l'accès](acces.md)).

## Rapport de la semaine

Une fois par semaine (le lundi à 9 h par défaut, réglable dans **Réglages › Alertes**), chaque destination reçoit un message de dix lignes au plus, à lire sur un téléphone, même quand tout va bien : la preuve qu'Argonis veille. Il ne calcule rien de plus que le dashboard : il lit le plan d'action, l'historique, les machines et les contrôles d'intrusion. Le verdict d'abord, des gestes et jamais des CVE :

```
ARGONIS · semaine du 15 déc. au 21 déc.
À faire : 4 gestes urgents, 3 autres (et 2 d'entretien).
• Mettre à jour l'image nginx (blog)
• Mettre à jour les paquets système de db1
• Reconstruire l'image api sur une base à jour (shop)
Corrigé : 12 failles cette semaine (4 nouvelles).
Machines : 2 signaux d'intrusion à examiner · vps3 ajoutée.
Éditeur : 40 failles sans correctif publié (dont 1 exploitée).
https://argonis.exemple.fr/correctifs
```

Trois gestes urgents sont nommés, les autres comptés ; une base ouverte sur Internet passe en tête (« • Fermer PostgreSQL à Internet sur db1 (port 5432 ouvert) »), une exposition « à vérifier » compte parmi les autres gestes. La ligne des machines dit ce qui a changé : machines muettes (et depuis quand), au contrôle d'intrusion non vérifié, signaux d'intrusion à examiner, machines ajoutées, machines où Argonis a du retard (« Argonis en retard sur srv-a (5 versions) », voir [Mettre à jour](installer.md#mettre-à-jour) ; une semaine calme le reste). Une semaine calme commence par « Rien à faire : toutes les machines répondent et sont vérifiées. » ; sans geste à faire mais avec une machine muette ou un signal d'intrusion, comme pour un dossier, par « Rien à faire : aucun geste en attente. », l'entretien sur sa ligne. (« et sont vérifiées » seulement quand le contrôle d'intrusion est actif et a vérifié les machines). Tant qu'une image n'a pas pu être analysée, elle dit plutôt « Rien à corriger dans ce qui a été lu : 3 cibles non lues, leurs failles sont inconnues. » ([Images non analysées](depots.md#images-non-analysées)). Une destination limitée à un dossier reçoit le rapport de ce dossier seulement, et son lien ouvre la page À faire sur ce dossier (`/correctifs?dossier=client-a`).

Il peut partir vers une destination dédiée (`ARGONIS_REPORT_WEBHOOK`) : elle remplace les destinations générales des alertes, et celles réservées à un dossier reçoivent toujours le rapport de leur dossier. Le bouton **Envoyer le rapport maintenant** l'envoie tout de suite, sans décaler celui de la semaine. Une destination en panne est retentée seule, une fois par heure, sans renvoyer le rapport aux autres ; au créneau suivant, le rapport manqué est abandonné, et le résultat affiché sous le bouton le dit. Son format est le sien (jamais `ARGONIS [score/10]`) : un filtre sur les alertes ne le prend pas pour une faille. `ARGONIS_REPORT=false` le coupe.

## Veille : pré-annonces, avis sans CVE, machines silencieuses

L'onglet **Veille** montre ce qui est annoncé avant d'être une faille complète :

- les **flux RSS ou Atom** configurés (`ARGONIS_FEEDS` ou **Réglages › Connecteurs**) : bulletins d'éditeurs, listes de diffusion publiées en flux (par exemple oss-security : `https://seclists.org/rss/oss-sec.rss`). Ils sont relus toutes les 30 min. Une entrée qui cite un paquet ou une image de l'inventaire déclenche une alerte `ARGONIS [!] #PREANNONCE - paquet`. Le rapprochement se fait par le nom (4 caractères au moins, mots courants exclus) : à vérifier. La première lecture d'un flux n'alerte pas sur son historique. Une liste de diffusion sans flux se branche par une passerelle mail vers RSS ;
- les **avis sans numéro CVE** (avis GitHub, paquets malveillants) qui touchent vos paquets, déjà corrélés par OSV ;
- l'état des **scores NVD** : quand un avis OSV n'a pas encore de score CVSS, le collecteur le demande au NIST (5 CVE par passage sans clé, 40 avec `ARGONIS_NVD_KEY`, redemandées toutes les 2 h tant que le NIST ne les a pas notées).

Une machine qui n'envoie plus son inventaire dans les délais (3 intervalles, 15 min au moins) déclenche une seule alerte `ARGONIS [!] #SILENCE - machine`, puis `#RETOUR` quand elle revient.
