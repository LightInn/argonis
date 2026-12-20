# Argonis : API d'appairage et de lecture (v1)

## Transport
- Listener dédié `ARGONIS_API_LISTEN` (port 8486 par défaut), servi par le processus sans privilèges.
- TLS 1.3 uniquement. Certificat auto-signé du principal, épinglé par son empreinte SHA-256 du DER (64 hexa minuscules). Le client refuse tout autre certificat.

## Appairage
QR code / lien : `argonis://pair?v=1&url=<url https encodée>&pin=<64 hexa>&code=<base64url, usage unique, 10 min>&name=<nom de l'instance encodé>`

`POST /api/v1/pair` `{code, device_name, recipient}`
- `recipient` : clé publique age générée sur l'appareil. Hybride post-quantique `age1pq1…` de préférence (filippo.io/age ≥ 1.4 côté Go). `age1…` X25519 est accepté, mais le dashboard le signale comme non post-quantique.
- Réponse 200 : `{device_id, verification, status:"pending"}`
- `verification` : 6 chiffres = (8 premiers octets de SHA-256("argonis-pair-v1\n" + code + "\n" + recipient), en big-endian) mod 1 000 000, sur 6 chiffres avec les zéros en tête. Le champ JSON est déjà mis en forme comme affiché : 3 chiffres, une espace, 3 chiffres ("123 456"), sur l'appareil comme dans le dashboard. Exemple de référence : code "code", recipient "age1pq1abc" donnent "126 481" ; l'humain compare, puis confirme ou refuse dans le dashboard.

`GET /api/v1/pair/{device_id}` → `{status}` parmi pending | approved | rejected | revoked

## Session (défi age)
`POST /api/v1/session/challenge` `{device_id}` → `{challenge_id, ciphertext}`
- `ciphertext` : base64 standard d'un fichier age binaire chiffré pour le recipient de l'appareil. Clair : 32 octets aléatoires. Valable 2 min, usage unique.
- 403 si l'appareil n'est pas approuvé ou s'il est révoqué.

`POST /api/v1/session` `{device_id, challenge_id, response}` (response : base64 des 32 octets) → `{token, expires_at}`
- Session de 15 min. En-tête `Authorization: Bearer <token>`.

`DELETE /api/v1/session` : déconnexion.

`DELETE /api/v1/pair/{device_id}` (Bearer) : l'appareil se révoque lui-même (« Oublier ce serveur »). Un appareil ne peut révoquer que lui-même.

## Lecture seule (synthèses uniquement, jamais les inventaires bruts ni les secrets)
`GET /api/v1/summary` → `{instance, generated_at, counts{critical,high,medium,low,unknown,fixable}, urgent, exploited, dismissed, last_scan{kind,status,finished_at,message}, nodes[{name,role,last_seen,silent,revoked,version,targets,last_error,hint}], targets[{id,node,kind,name,image,state,public_ports[],packages,counts{…},coolify{name,kind,project,fqdn,git}}]}`

`nodes[].last_error` (ajouté, absent si vide) : les avertissements du dernier envoi ou, pour une machine `silent`, la raison du dernier échec que le secondaire a signalée (principal injoignable, inventaire refusé…).

`nodes[].hint` (ajouté, absent si vide) : pour un secondaire `silent` qui n'a signalé aucune raison, ce que le principal en sait (version trop ancienne pour signaler ses échecs, service qui tourne mais n'envoie rien, aucun contact depuis l'enregistrement) et la commande à lancer sur la machine.

`GET /api/v1/findings?target=&severity=&q=&fixable=1&kev=1&priority=&dismissed=1&limit=` → `{findings[{target_id,node,target_name,coolify_name,coolify_project,ecosystem,package,version,vuln_id,cves[],summary,severity,score,fixed,first_seen,priority,priority_level,kev,ransomware,epss,exposed,status,status_note,postponed_until,criticality}]}`

Les constats sont triés par priorité décroissante. `priority` (0 à 100) = gravité CVSS × 4 + 30 si la faille est dans le catalogue KEV de la CISA + jusqu'à 20 selon EPSS (plein à 50 %) + 10 si la cible est exposée (port publié hors boucle locale ou domaine Coolify). `priority_level` : `urgent` (≥ 70), `haute` (≥ 50), `moyenne` (≥ 30), `basse`. Le filtre `priority` garde ce niveau et les plus pressants ; `epss` vaut 0 quand le score est inconnu. Champs ajoutés en v0.2, les clients plus anciens peuvent les ignorer.

Suivi (v0.2, décidé dans le dashboard, lu seulement par l'API) : `status` vaut `open`, `in_progress`, `postponed` (avec `postponed_until`), `accepted` (risque accepté) ou `false_positive`, avec `status_note` comme justification. Par défaut la liste et les compteurs excluent les constats écartés (faux positifs, risques acceptés, reports pas encore échus) ; `dismissed=1` ne renvoie qu'eux. `criticality` (`critique`, `normale`, `faible`) est la criticité manuelle de la cible : +10 ou -15 de priorité.

### Pertinence (v0.3, champs ajoutés)
La gravité brute ne dit pas si la faille est atteignable : 36 CVE curl « 9.8 » sur une fonctionnalité FTP jamais utilisée pèsent autant qu'une faille dans une bibliothèque réellement chargée. Chaque constat porte donc, en plus de `severity` et `priority` (inchangés) :
- `relevance` : `relevant` (à examiner), `unlikely` (présente mais probablement hors d'atteinte) ou `unused` (le code vulnérable n'est pas exécuté ici) ;
- `relevance_reasons[{code,text,basis}]` : pourquoi. `basis` vaut `detected` (fait observé : paquet Go non lié dans le binaire, dépendance de développement d'un lockfile, faille à vecteur local dans un conteneur, outil de build embarqué, faille propre à Windows/macOS, conteneur arrêté (code `stopped` : exited, dead, created ; un redéploiement Coolify laisse l'ancien conteneur arrêté jusqu'au nettoyage), ancien noyau resté installé sur l'hôte (code `kernel_not_booted` : même source que le noyau qui tourne, autre version ; sans relevé du noyau, rien n'est conclu), installation explicite par le Dockerfile, KEV) ou `assumed` (hypothèse : outil système de la couche de base, fonctionnalité annexe d'une bibliothèque, EPSS < 1 % sur un paquet système de conteneur, fichiers du noyau dans un conteneur). Une hypothèse ne s'applique jamais à une faille KEV ni à un paquet vu dans un binaire.

Règles de l'hôte et paquets binaires (champs ajoutés) :
- chaque constat d'un paquet système ajoute `binaries[]` (absent si inconnu) : les paquets binaires réellement installés pour le paquet source `package` (les fiches des distributions sont rangées par paquet source : `package` vaut `qemu` quand seul `qemu-utils` est installé). Un client montre « qemu (installé : qemu-utils) » quand la liste diffère de `[package]` ;
- nouveaux codes de raison : `no_fix_low_epss` (`assumed`, hôte : aucun correctif publié, EPSS < 1 %, faille connue depuis plus de 30 jours ; redevient `relevant` dès qu'un correctif paraît ; jamais pour le noyau qui tourne ni, tant que les services qui écoutent ne sont pas relevés, pour un paquet qui fournit d'ordinaire un démon : openssh, serveurs web, bases de données, messagerie, DNS…), `disputed` (`detected`, toutes cibles : faille contestée par l'éditeur ou les mainteneurs, d'après les marqueurs des fiches CVE « ** DISPUTED ** » ou « NOTE: … disputes … »), `surface_not_installed` (`detected`, `unused` : la partie du paquet source visée par la faille n'est pas installée, par exemple l'émulateur `qemu-system-*` quand seul `qemu-utils` l'est ; seulement pour Debian et Ubuntu, pour quelques paquets sources vérifiés — qemu, openssh, samba, mariadb, postgresql — et quand tous les paquets binaires installés sont connus). `minor_feature` vaut désormais aussi pour l'hôte. Aucune de ces raisons ne s'applique à une faille KEV ; sur l'hôte, aucune hypothèse ne s'applique à une cible exposée ;
- `summary` n'est plus vide pour les fiches sans résumé (DEBIAN-CVE-*) : première phrase des détails, coupée à 160 caractères, sinon la description anglaise du NIST.

`GET /api/v1/findings?relevance=relevant|noise|unlikely|unused|all` : sans paramètre, tous les constats sont renvoyés comme avant (rétro-compatible) ; `relevance=relevant` masque le bruit, `noise` ne renvoie que `unlikely` et `unused`. À priorité égale les constats pertinents sont listés d'abord. Rien n'est jamais supprimé : le bruit reste consultable avec sa raison.

`GET /api/v1/summary` ajoute `relevant{critical,high,medium,low,unknown,fixable}` (mêmes compteurs, failles pertinentes seulement), `noise` (nombre de failles masquées) et `urgent_relevant` ; chaque cible ajoute `relevant` et `noise`. `counts` et `urgent` restent la gravité brute. Les notifications (Discord, Slack, ntfy, JSON) et le serveur MCP (`relevance`, pertinentes par défaut) ignorent le bruit.

### Vue d'ensemble et impact (v0.4, champs ajoutés)
`GET /api/v1/summary` ajoute `new_24h` et `new_7d` (failles pertinentes distinctes apparues depuis 24 h / 7 jours) et `top_risks[{target_id,name,project,node,urgent,kev,relevant,max_priority,exposed}]` : les cinq cibles les plus menacées, de la pire à la moins grave (urgentes d'abord, puis exploitées, puis priorité maximale), d'après leurs seules failles pertinentes.

`GET /api/v1/summary` ajoute `patches[{at,kind,subject,summary,ids[],urgent}]` : les correctifs devenus disponibles ces 7 derniers jours, du plus récent au plus ancien. `kind` vaut `vuln` (des failles suivies passent de « sans correctif » à corrigeables ; `ids` les liste, `urgent` : l'une est exploitée ou urgente) ou `version` (nouvelle version publiée d'une image ou d'un chart). Le tableau est vide tant que rien n'est survenu ; le premier passage après une mise à jour d'Argonis n'inscrit rien. Les mêmes événements déclenchent l'alerte `#PATCH` (réglage `alerts.patch`, `ARGONIS_NOTIFY_PATCH`, activé par défaut).

Chaque constat ajoute `impact` (`RCE`, `TAKEOVER`, `CLIENT`, `DB`, `LEAK`, `CORRUPTION`, `BLACKOUT` ou `VULN`, heuristique sur le texte de la fiche) et `alert_status` (`alerte` sans CVE, `ouverte` CVE sans correctif, `patchée` correctif publié). Ce sont ceux des messages d'alerte `ARGONIS [score/10] #impact - projet`.

### Projets, cycle de vie, remédiation et veille (v0.5, champs et routes ajoutés)
Chaque cible de `summary.targets` ajoute `project` (application à laquelle elle appartient : projet Coolify, projet docker compose, application Kubernetes — `app.kubernetes.io/part-of`, Argo CD, Flux, Helm — ou espace de noms ; vide pour l'hôte) et `platform` (`true` pour les composants de la plateforme : Coolify lui-même, espaces de noms système de Kubernetes). Chaque constat ajoute `project`.

`GET /api/v1/findings` accepte `project=` (constats d'un projet) et `offset=` (pagination, avec `limit`). Chaque constat ajoute `stage`, l'étape du cycle de vie : `exposed` (aucune version corrigée publiée), `upstream` (corrigée en amont : l'image est utilisée telle quelle, c'est à son éditeur de livrer le correctif) ou `available` (version corrigée installable par vous). Les étapes `deployed` et `verified` concernent les constats disparus (dashboard), `announced` les pré-annonces.

`GET /api/v1/remediation?target=&vuln=` → `{finding{…}, stage, stage_label, role, outage, remedies[{kind,label,detail,possible,recommended,status}]}`. `kind` : `update` (mettre à jour), `workaround` (contourner, avec le contournement extrait de l'avis s'il en décrit un), `reduce` (réduire l'exposition), `cut` (couper), `postpone` (reporter), `not_affected` (non concerné). `possible` : applicable en l'état ; une seule option est `recommended`. `status` est le statut de suivi à enregistrer si l'on retient l'option. `role` (`proxy`, `app`, `worker`, `database`, `cache`, `infra`) et `outage` (`none`, `minutes`, `hours`, `any`, vide si non déclarée) sont la topologie de la cible, déclarée dans le dashboard (le rôle est deviné d'après l'image à défaut). 404 `not_found` si le constat n'existe pas.

`GET /api/v1/announcements?matched=1&limit=` → `{announcements[{title,link,summary,feed,published,seen_at,matches[]}]}` : entrées des flux de veille (RSS, Atom), les plus récentes d'abord. `matches` liste les paquets ou images de l'inventaire cités ; `matched=1` ne garde que celles-là.

Les scores CVSS absents des avis OSV sont complétés par la base NVD du NIST : `severity` et `score` d'un constat peuvent donc venir du NIST.

## Suivi depuis l'appareil (v0.6)
`POST /api/v1/triage` `{target_id, vuln_id, status, note, until}` → `{target_id, vuln_id, status, status_label, note, until}` : enregistre le suivi d'un constat, avec les règles et l'historique (`triage_log`) de la colonne « Suivi » du dashboard. `status` : `open` (à traiter, efface le suivi), `in_progress`, `postponed` (`until` requis, dans le futur : RFC3339 ou `AAAA-MM-JJ`), `accepted` ou `false_positive` (`note` requise : la justification). 400 `invalid_request` avec le motif, 404 `not_found` si la cible est inconnue. Sert au serveur MCP d'Argonis Desktop (`argonis-desktop mcp`), qui permet à un assistant d'enregistrer une décision prise avec l'utilisateur.

## Plan d'action (v0.6)
`GET /api/v1/actions?project=&target=` → `{actions[…], urgent, open, fixable, waiting, waiting_exploited}` : la vue d'ensemble du dashboard. Une faille n'est pas une tâche : chaque constat corrigeable est rangé sous le geste qui le corrige, et un client devrait montrer ces gestes plutôt que la liste des failles.
- `open` : failles distinctes à traiter (hors écartées et non utilisées) ; `fixable` : dont corrigées par une action ; `waiting` : rien à faire pour l'instant, soit parce qu'aucun correctif n'est publié, soit parce que le correctif existe en amont mais que l'éditeur ne l'a pas livré dans l'image, qui tourne déjà en dernière version connue (ces failles ne forment alors plus d'action ; `waiting_exploited` : dont exploitées en vrai) ; `urgent` : actions urgentes.
- Chaque action : `{id, kind, title, project, targets[{id,name,node}], ecosystem, package, from, to, via[], vulns[], fixes, relevant, before, after, up_to, exploited, urgent, priority, priority_level, steps[], command, links[{label,url}], declared[{repo,file,line,current,latest,link}]}`, urgentes d'abord puis par priorité. `kind` : `host` (paquets système de l'hôte), `image` (image utilisée telle quelle : version plus récente), `rebuild` (reconstruire sur une base à jour), `dep` (dépendance directe, `from` → `to`), `deps` (dépendances indirectes, tirées par `via`), `mitigate` (faille exploitée sur une cible exposée sans correctif : réduire l'exposition). `fixes` : failles distinctes corrigées (`vulns` : au plus 30 identifiants) ; `relevant` (ajouté en v0.12) : parmi elles, celles qui concernent l'utilisateur ; à zéro, le geste est de l'entretien (il ne corrige que du bruit) et passe après tous les autres ; `before` → `after` : failles de ces cibles avant et après ; `up_to` : « jusqu'à », selon ce que la nouvelle image embarque. `steps` et `command` disent comment faire ; `links` mène à Coolify ou au dépôt ; `declared` : où la version est écrite dans un dépôt GitOps.
- `declared[]` gagne (champs ajoutés ; `pr` et `prs` sont absents sans demande de fusion) `name` (image ou chart écrit à cette ligne, toujours présent quand il est connu), `pr{number,url,title,to,state,ci}` — la demande de fusion à faire ou à suivre, celle de Renovate — et `prs[]` (toutes celles qui touchent la ligne ; `pr` est la plus petite qui atteint la dernière version). `state` : `open`, `draft`, `conflict` ou `merged` (fusionnée depuis moins de 48 h, en attente du déploiement) ; `ci` : `success`, `failure`, `pending` ou vide. Quand une PR est à fusionner, `command` est vide : on fusionne d'abord. `declared_ambiguous` (présent si vrai) : plusieurs déclarations possibles pour cette cible, aucune règle de rattachement ne tranche ; un client ne doit pas présenter l'une d'elles comme certaine.
- `version_check` (champ ajouté, présent pour les actions `image`, y compris les charts Helm : ce qu'Argonis sait de la dernière version) : `newer` (une version plus récente est connue : `to`), `unknown` (Argonis n'a pas pu vérifier si une version plus récente existe : `to` est vide, les étapes le disent) ; une image ou un chart déjà à la dernière version connue (`latest`) ne forme plus d'action, ses failles passent en `waiting`. Une image suivie par un tag flottant (`latest`, `stable`…) se vérifie par son condensat : si le tag désigne encore, dans le registre, l'image qui tourne, elle est à jour (plus d'action) ; s'il en désigne une plus récente, l'action est « Retélécharger l'image … » (`newer`, `to` vide) ; si le condensat est inconnu (secondaire plus ancien, registre injoignable), `unknown`. La dernière version d'un chart se lit dans son dépôt Helm, ou sur ArtifactHub quand le dépôt n'est pas connu (jamais sur un simple nom : la version installée doit figurer dans le paquet retenu).
- `project` ou `target` restreignent le plan (les compteurs `open`, `fixable` et `waiting` ne sont alors pas calculés).

### PR prêtes à fusionner et ouverture de PR (champs et routes ajoutés)
- `GET /api/v1/actions` gagne `ready` (nombre d'actions dont une PR est **prête à fusionner** : ouverte, ni brouillon ni conflit, CI vert) et `open_pr{enabled, reason}`. Les actions prêtes sont placées **en tête** de `actions[]`, puis l'ordre habituel (urgentes d'abord, par priorité de ce qu'elles corrigent). Chaque action gagne `ready_to_merge` et `can_open_pr` (une de ses déclarations n'a aucune PR et une version plus récente est connue), et chaque `declared[]` gagne `can_open_pr`. `open_pr.enabled` est faux tant que le réglage `connectors.open_pr` est désactivé (défaut) ou que le jeton d'écriture `connectors.github_write_token` manque ; `reason` dit quoi faire.
- `POST /api/v1/actions/open-pr` `{action, repo, file}` → 202 `{requested, status:"pending", repo, file, name}` : **écrit sur GitHub**, un client ne l'appelle qu'avec l'accord explicite de l'utilisateur. Le collecteur, seul à détenir le jeton d'écriture, crée une branche `argonis/…`, y commite la seule ligne de version et ouvre **une** PR (le corps dit ce qui a changé et pourquoi : failles corrigées, priorité). Il ne fusionne jamais et n'écrit jamais sur la branche principale ; il ne rouvre pas une PR déjà ouverte pour la même ligne et la même version. `action`, `repo` et `file` viennent de `actions[].id` et de `declared[]` ; tout le reste est relu côté serveur. Erreurs : 400 `invalid_request`, 404 `not_found` (le plan a changé), 409 `open_pr_disabled` (réglage ou jeton manquant, le message dit lequel), 409 `open_pr_busy` (une demande attend le collecteur), 409 `open_pr_not_openable` (la ligne a déjà une PR).
- `GET /api/v1/actions/open-pr?repo=&file=&name=` (valeurs de la réponse 202) → `{state, url, number, existing, message, at}` : `state` vaut `pending` (le collecteur n'a pas encore répondu, au plus ~10 s), `ok` (`url` et `number` de la PR ; `existing` si elle existait déjà) ou `error` (`message` dit pourquoi : droits GitHub insuffisants, ligne modifiée depuis l'analyse, PR de Renovate déjà ouverte…). 404 sans demande connue.
- Permissions GitHub du jeton d'écriture (réglage séparé du jeton de lecture, fine-grained, limité aux dépôts d'infrastructure) : « Contents : Read and write » et « Pull requests : Read and write ». Sans elles, GitHub refuse et `message` l'explique.

## Historique (champs et routes ajoutés)
Après chaque analyse, le collecteur compare les constats à ceux de l'analyse précédente et note ce qui est apparu et ce qui a disparu, avec la raison ; les décisions de suivi s'y ajoutent.

`GET /api/v1/history?kind=&period=&day=&noise=1&target=&offset=&limit=` → `{since, today, week, month, days[…], open, urgent, median_fix_hours, opened_this_week, resolved_all_time, events[…], more}`.
- `since` : début du suivi (vide : aucune analyse suivie encore, tout le reste est à zéro). `today`, `week` (7 jours), `month` (30 jours) : `{new, resolved, fixed, gone, triaged, urgent}`, failles **pertinentes** seulement ; `resolved` = `fixed` (mise à jour, paquet retiré, avis révisé) + `gone` (cible retirée) ; `urgent` : urgentes ou exploitées disparues. `open`, `urgent` (racine) : pertinentes ouvertes au dernier relevé, dont urgentes. `median_fix_hours` : délai médian entre apparition et disparition. `utc_offset_minutes` : décalage de l'heure du serveur, qui découpe les jours (pour regrouper `events` comme `days`).
- `days` : les 30 derniers jours, du plus ancien au plus récent, en heure locale du serveur : `{day (AAAA-MM-JJ), new, new_severity (la plus grave des nouvelles), resolved, triaged, open, urgent}` ; `open` vaut -1 quand le jour n'a pas de relevé.
- `events` : le journal, le plus récent d'abord : `{at, kind, label, target_id, target_name, project, vuln_id, package, version, to_version, severity, priority, priority_level, relevance, kev, opened_at, open_hours, status, note}`. `kind` : `new`, `fixed` (`to_version` : la version installée maintenant), `removed` (paquet désinstallé), `gone` (cible retirée), `withdrawn` (l'avis ne touche plus cette version), `triage` (décision : `status`, `note`). `open_hours` : depuis combien de temps la faille était là quand elle a disparu.
- Filtres : `kind` (`resolved` : toutes les disparitions, `new`, `triage` ; vide : tout), `period` (`1`, `7` par défaut, `30`, `all`) ou `day` (un jour, AAAA-MM-JJ), `noise=1` (bruit compris ; par défaut pertinentes seulement, les décisions toujours), `target`. `limit` (100 par défaut, 500 au plus) et `offset` paginent ; `more` : il en reste. 400 `invalid_request` pour un filtre inconnu.

## Contrôle d'intrusion (champs et routes ajoutés)
Au moins une fois par 24 h, le collecteur lit chaque machine (l'hôte et ses instances Incus) pour y chercher des signes d'une intrusion déjà en place. Le contrôle est lent et sobre par conception ; ce qu'un passage a coûté est dans la réponse. Aucun secret : seulement des noms de comptes, des empreintes de clés publiques, des adresses et des chemins.

`GET /api/v1/intrusion?node=&closed=1` → `{nodes[…], signals[…]}`. `node` restreint à une machine ; `closed=1` ajoute les signaux clos.
- Chaque machine : `{node, last_run{at, duration_ms, ok, incomplete, files, bytes, cpu_ms, message}, baseline, validated, pending, pending_review, pending_expected, unreadable{contrôle: motif}, unavailable{contrôle: motif}, skipped[]}`. `baseline` : une référence existe ; `validated` : elle est validée en entier ; `pending` : éléments qui attendent la validation ; `pending_entries[{check, key, title, path, expected, reason}]` et `pending_digest` les détaillent (présents tant que la référence n'est pas validée) : un client montre cette liste à l'utilisateur avant de valider. Chaque élément est classé : `expected: true` quand il est démontrablement d'origine (fichier livré par un paquet dpkg ou apk et non modifié, unité systemd identique à celle qu'un paquet livre sous ce nom ou qui déclare ce nom en `Alias=`, compte système sans shell de connexion ni mot de passe utilisable, groupe système sans membre ou groupe personnel d'un compte ; dans le doute, l'élément est à regarder), `reason` dit pourquoi (« livré par le paquet sudo, non modifié ») ou ce qui mérite un regard (comptes avec shell, groupes qui ont des membres, clés SSH, tâches et unités hors paquet, ports). Les éléments à regarder viennent d'abord ; `pending_review` et `pending_expected` les comptent. Un client peut replier les éléments d'origine, mais la validation porte sur la liste entière, et `pending_digest` ne dépend ni de l'ordre ni du classement. `unavailable` : contrôles **indisponibles ici** (la machine n'offre rien à lire, par exemple aucun journal pour les connexions SSH : ni journal d'authentification, ni journal de systemd ; un journal de systemd présent mais illisible rend le contrôle impossible, pas indisponible) : à dire, sans empêcher de présenter la machine comme saine. `unreadable` : contrôles **impossibles** (fichier illisible, journal absent ou trop gros) : un client ne doit jamais les présenter comme « propres », pas plus qu'une machine dont `last_run.ok` est faux ou dont `incomplete` est vrai (budget de temps épuisé : les contrôles de `skipped` sont refaits au passage suivant). Une instance arrêtée donne un passage `ok:false` (« machine arrêtée »), jamais un ancien résultat « propre » ; un client ne présente pas non plus comme propre un `last_run.at` vieux de plus de 36 h.
- Chaque signal : `{id, node, check, key, change, severity, title, detail, status, status_note, first_seen, last_seen, closed}`. `change` : `rule` (règle absolue : toujours anormale, comme un second compte root), `added`, `modified` ou `removed` (écart à la référence validée). `severity` : `critique`, `haute`, `moyenne` ou `basse`. `status` : `open`, `in_progress`, `accepted` (risque accepté) ou `false_positive`.
- Tant que la référence d'une machine n'est pas validée, seules les règles absolues produisent un signal : le premier passage dresse ce que la machine contient, c'est à l'utilisateur de le relire.

`POST /api/v1/intrusion/validate` `{node, digest}` → `{node, validated}` : valide la référence en attente de la machine, **telle que l'utilisateur l'a relue** : `digest` est le `pending_digest` de la liste affichée (400 s'il manque). Si un passage a ajouté un élément entre-temps : 409 `stale`, rien n'est validé, il faut relire. Geste engageant : `argonis mcp` (sur le serveur) ne l'expose pas ; le serveur MCP d'Argonis Desktop l'offre à un assistant, qui doit avoir montré la liste à l'utilisateur et obtenu son accord.

`POST /api/v1/intrusion/triage` `{id, status, note}` → `{id, status, status_note}` : enregistre une décision sur un signal. `accepted` sur un écart l'intègre à la référence et le clôt. 400 `invalid_request` pour un statut ou un signal inconnu.

## Réglages (v0.4)
Tout appareil appairé et connecté peut lire et modifier les réglages du serveur (alertes, connecteurs, analyses, mises à jour) : c'est le même niveau de confiance que le dashboard. Les secrets ne sont jamais renvoyés.

`GET /api/v1/settings` → `{groups[{id,label,help}], fields[{key,group,label,help,kind,options,secret,value,set,source,hosts[]}], test_alert{at,message,pending}, update{version,latest,available,running,error,checked_at,changelog[{tag,date,notes}]}}`

- (v0.8) Le groupe `display` (Interface) porte `display.sober` (booléen, mode sobre) : les clients graphiques peuvent le suivre pour adopter une interface sobre sur ce serveur.
- `kind` : `text`, `secret`, `bool`, `duration`, `select`, `list`. Le client dessine ses formulaires à partir de `fields` : un nouveau réglage apparaît sans changer l'application.
- `value` est la valeur effective (texte ; `true`/`false` pour un booléen, `30m` pour une durée), vide pour un secret ; `set` dit si une valeur existe. `source` : `réglage` (modifié par un client) ou `environnement`.
- Ajoutés en v0.5 : `connectors.nvd` (booléen) et `watch.feeds` (liste d'adresses de flux RSS ou Atom, non secrète).
- `alerts.webhooks` est une liste de destinations : `hosts[{kind,host,managed,index}]` (jamais l'adresse complète, qui contient un secret). `managed` : fixée par l'environnement du serveur, non modifiable.

`PATCH /api/v1/settings` `{set:{clé:valeur}, clear:[clé], append:{clé:valeur}, drop:{clé:[index]}}` : tout est validé avant d'enregistrer quoi que ce soit ; la réponse est celle du GET. `set` remplace, `clear` revient à la valeur du serveur, `append` ajoute une destination d'alerte (`alerts.webhooks`), `drop` en retire par `index`. Erreur 400 `invalid_request` avec le motif en français. Le collecteur applique les changements sous 10 secondes, sans redémarrage.

`POST /api/v1/settings/test-alert` → 202 : demande un message d'essai à toutes les destinations ; le résultat se lit dans `test_alert`.
`POST /api/v1/settings/test-connector` → 202 : demande au collecteur de tester les dépôts connectés (`connectors.repos`, jeton `connectors.github_token`) ; le résultat se lit dans `connector_test` de `GET /api/v1/settings` : `{at, ok, message, repos[{name, ok, message}], prs, pending}` (`pending` : un test attend le collecteur ; `prs` : PR de Renovate vues). Les réglages `connectors.repos` (une ligne `nom=url@branche` ou `github:organisation/*`), `connectors.repo_map` (`dépôt:préfixe=motif`), `connectors.pr_interval` et `connectors.github_token` (secret : jamais renvoyé, seulement `set`) suivent le format générique des champs. `GET /api/v1/settings` donne aussi `pr_sync{at, message}` : la date de la dernière lecture des PR et l'erreur éventuelle (jeton refusé, dépôt introuvable, limite de débit) ; un client l'affiche à côté des PR, car sans lui un plan peut montrer une PR fermée depuis.

Ajoutés en v0.12 (additifs) :

- `POST /api/v1/settings/repo-catalog` → 202 : demande au collecteur la liste des dépôts que le jeton `connectors.github_token` peut lire (il la relit aussi seul quand le jeton change). Elle se lit dans `repo_catalog{at, message, repos[{full_name, branch, private}], pending}` de `GET /api/v1/settings` : `message` donne l'erreur de la dernière lecture (jeton refusé…), `pending` qu'une lecture attend le collecteur. Pour surveiller un dépôt coché, ajoutez la ligne `nom=https://github.com/full_name.git@branch` à `connectors.repos`.
- `connector_test.repos[]` gagne `missing[]` : les droits qui manquent au jeton sur ce dépôt (`"Contents : Read-only"`, `"Pull requests : Read-only"`), quand il voit le dépôt sans pouvoir le lire en entier.
- `connectors.repos` accepte aussi `organisation/nom` ou l'adresse GitHub seule : la ligne est enregistrée sous la forme `nom=https://github.com/organisation/nom.git`. `origin.own_images` est validé (motifs `registre/projet/*`, sans `https://` ni tag) et normalisé à un motif par ligne.

`POST /api/v1/update` → 202 : installe la dernière version et redémarre le service. 409 `up_to_date` ou `update_running` sinon.

`GET /api/v1/vulns/{id}` → `{id,summary,details,severity,score,cves[],published,modified,references[],findings[…]}`

## Conventions
- Dates en RFC3339 UTC.
- Erreurs : `{error, code}`. `error` est un texte en français pour l'humain, `code` une valeur stable pour le programme :

| code | HTTP | sens |
| --- | --- | --- |
| `invalid_request` | 400 | requête illisible ou champ invalide |
| `invalid_code` | 403 | code d'appairage faux, expiré ou déjà utilisé |
| `pending` | 403 | appareil en attente de confirmation |
| `rejected` | 403 | appairage refusé dans le dashboard |
| `revoked` | 403 | appareil révoqué |
| `expired` | 401 | défi expiré, déjà utilisé ou réponse fausse : redemander un défi |
| `unauthorized` | 401 | Bearer absent, inconnu ou expiré : refaire le défi |
| `not_found` | 404 | appareil, faille ou constat inconnus |
| `rate_limited` | 429 | plus de 30 requêtes non authentifiées par minute et par adresse (`Retry-After: 60`) |
| `internal` | 500 | erreur du serveur |
- Des champs seront ajoutés (kev, epss, priority, status, criticality) : ignorer les champs inconnus.
- Sévérités : CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN.

## Côté serveur
- Activer : `ARGONIS_API_LISTEN=0.0.0.0:8486` ; `ARGONIS_API_URL` donne l'adresse mise dans le QR code (sinon déduite de `ARGONIS_PUBLIC_URL`).
- Appairer : bouton « Appairer un appareil » du dashboard, ou `sudo argonis device pair` (QR code dans le terminal). Confirmer : dashboard, ou `argonis device approve <id>`.
- Révoquer : dashboard, `argonis device revoke <id>`, ou l'appareil lui-même.
