<div align="center">

# Argonis

**Quelles failles touchent vraiment vos serveurs, vos conteneurs et vos clusters ? Et que faut-il corriger en premier ?**

[![CI](https://github.com/LightInn/argonis/actions/workflows/ci.yml/badge.svg)](https://github.com/LightInn/argonis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LightInn/argonis?sort=semver)](https://github.com/LightInn/argonis/releases)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)

[Installation](#installation-sur-le-serveur-coolify) ·
[Kubernetes](#kubernetes-k3s-flux-terraform-ansible) ·
[Configuration](#configuration) ·
[Plan d'action](#plan-daction) · [Alertes](#priorisation-et-alertes) ·
[API](docs/api.md) ·
[Application desktop](desktop/README.md) ·
[Releases](https://github.com/LightInn/argonis/releases)

</div>

Un binaire Go, installé sur chaque machine, qui inventorie ce qui tourne (hôte, conteneurs Docker, pods Kubernetes), le rapproche d'[OSV.dev](https://osv.dev) et vous dit **quelles failles comptent**, sur quelle application, et si un correctif existe. Pas de base à installer, pas de compte externe : seuls les noms et versions de paquets quittent la machine.

![Constats triés par priorité](docs/images/priorite.png)

## Ce qu'il fait

| | |
| --- | --- |
| **Inventaire** | [OSV-SCALIBR](https://github.com/google/osv-scalibr) : paquets de l'hôte (dpkg, apk, rpm, pacman), contenu de chaque image (système, lockfiles npm, Python, Go, Java…), pods Kubernetes. |
| **Correspondance** | [OSV.dev](https://osv.dev) : sévérité CVSS, CVE liées, plus petite version corrigée. |
| **Plan d'action** | La vue d'ensemble dit quoi faire, pas combien de failles il y a : chaque faille corrigeable est rangée sous le geste qui la corrige (mettre à jour une image, reconstruire sur une base à jour, monter une dépendance directe, rafraîchir les dépendances indirectes, recompiler avec un Go plus récent), avec le gain (avant → après), la commande et les liens Coolify et dépôt. |
| **Priorité** | Score de 0 à 100 : gravité, exploitation réelle ([KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)), probabilité d'exploitation ([EPSS](https://www.first.org/epss/)), exposition. |
| **Pertinence** | Le bruit (outil de build, fonctionnalité inutilisée, paquet Go non lié) est masqué **avec sa raison**, jamais supprimé. |
| **Alertes** | Discord, Slack, ntfy ou webhook JSON : `ARGONIS [9.8/10] #RCE - projet`, au plus un message par jour, seulement pour ce qu'on peut faire maintenant. |
| **Coolify** | Chaque conteneur est rattaché à son application, son projet, son domaine et son dépôt git. |
| **Cluster** | Un principal et des secondaires à la manière de K3s, pour un cluster réparti sur plusieurs VPS. |
| **Projets** | Conteneurs et pods regroupés par application : projet Coolify, docker compose, application Kubernetes (Argo CD, Flux, Helm) ou espace de noms ; la plateforme à part. |
| **Suivi** | En cours, reportée, risque accepté, faux positif, avec justification et historique. |
| **Cycle de vie et remédiation** | Chaque faille a son étape (exposé, corrigé en amont, installable, déployé, vérifié) et ses options : mettre à jour, contourner, réduire l'exposition, couper, reporter, non concerné, selon la topologie déclarée. |
| **Historique** | Après chaque analyse, ce qui a disparu (paquet mis à jour, paquet retiré, cible supprimée, avis révisé) et ce qui est apparu, jour par jour ; traitées et nouvelles du jour, de la semaine et du mois, failles ouvertes sur 30 jours, délai médian de correction, décisions de suivi. |
| **Veille** | Pré-annonces des flux RSS / Atom rapprochées de l'inventaire, avis sans CVE, scores NVD pour les avis qui n'en ont pas ; alerte si une machine se tait. |
| **Incus** | VM et conteneurs Incus de tous les projets, et les clusters k3s qu'ils portent. |
| **Intrusions** | Une fois par jour, chaque machine (l'hôte et ses VM Incus) est lue pour y chercher des signes d'une intrusion déjà en place : compte ou clé SSH ajoutés, tâche planifiée suspecte, port ou connexion inhabituels. Sobre et lent par conception. |
| **Mises à jour** | Surveille les nouvelles versions de vos images, charts et modules (à la Renovate). |
| **Interfaces** | Dashboard web, [application desktop](desktop/README.md), [API](docs/api.md), serveur MCP pour un assistant IA. |

## Sommaire

- [Fonctionnement](#fonctionnement) · [Plusieurs machines](#plusieurs-machines-cluster-coolify) · [Application desktop](#application-desktop-et-appairage)
- [Installation](#installation-sur-le-serveur-coolify) · [Kubernetes, Flux, Terraform, Ansible](#kubernetes-k3s-flux-terraform-ansible) · [K3s sur un nœud](#k3s--argonis-installé-sur-un-nœud) · [Configuration](#configuration) · [Commandes](#commandes)
- [Priorisation et alertes](#priorisation-et-alertes) · [Paramètres modifiables](#paramètres-modifiables-depuis-le-dashboard-et-lapplication) · [Suivi](#suivre-les-failles) · [Pertinence](#pertinence--réduire-le-bruit)
- [Cycle de vie et remédiation](#cycle-de-vie-et-options-de-remédiation) · [Veille](#veille--pré-annonces-avis-sans-cve-machines-silencieuses) · [Incus](#hôte-incus-vm-et-k3s-dans-les-vm) · [Intrusions](#détecter-une-intrusion) · [Performances](#performances)
- [Assistant IA (MCP)](#assistant-ia-mcp) · [Versions à suivre](#suivre-les-nouvelles-versions-à-la-renovate) · [Développement](#développement)

## Documentation

- [API de l'application desktop](docs/api.md) : appairage, lecture, réglages
- [CI et export](docs/ci.md) : `argonis check` dans une CI (texte, JSON, SARIF pour GitHub code scanning), export CSV / JSON des failles
- [Sécurité d'Argonis](docs/securite.md) : modèle de menace, ce qui est protégé et ce qui ne l'est pas
- [Application desktop](desktop/README.md) et [sa publication](desktop/docs/RELEASING.md)
- [Bible de design Atlas](docs/design/atlas.md) : couleurs, écrans et pré, pour le dashboard comme pour le desktop
- [Notes de conception](docs/conception/) : specs et plans des grandes fonctionnalités
- [CLAUDE.md](CLAUDE.md) : architecture et conventions, pour qui contribue

## Fonctionnement

Deux processus, comme prévu dans la synthèse :

| Service | Utilisateur | Rôle |
| --- | --- | --- |
| `argonis-collector` | root | lit l'hôte et Docker, interroge OSV et Coolify, écrit la base. **N'ouvre aucun port.** |
| `argonis-web` | `argonis` (sans privilèges) | sert le dashboard. Lit la base et ne peut qu'y déposer une demande d'analyse. |

La base `/var/lib/argonis/argonis.db` appartient au groupe `argonis`. Le jeton Coolify n'est lisible que par le collecteur (`/etc/argonis/collector.env`, 0600).

Cycle du collecteur :

- **toutes les heures** (`ARGONIS_SCAN_INTERVAL`) : inventaire de l'hôte, liste des conteneurs, inventaire des images **nouvelles** seulement (une image identifiée par son ID ne change pas), puis correspondance OSV ;
- **toutes les 30 min** (`ARGONIS_MATCH_INTERVAL`) : nouvelle correspondance OSV seule, pour voir les failles publiées depuis. Seules les fiches nouvelles ou modifiées sont retéléchargées ;
- **à la demande**, depuis le bouton du dashboard (prise en compte sous 10 s).

Seuls les noms et versions de paquets sont envoyés à `api.osv.dev`, jamais de chemins ni de noms d'hôte.

## Plusieurs machines (cluster Coolify)

| Mode | Où | Rôle |
| --- | --- | --- |
| **Principal** | une machine, en général celle où tourne Coolify | base, correspondance OSV, dashboard, réception des secondaires ; il inventorie aussi sa propre machine |
| **Secondaire** | chaque autre machine | inventorie l'hôte et ses conteneurs et l'envoie au principal ; ni base, ni interface, **ni port ouvert** |

**Pilotage depuis le principal** : la section Machines des réglages (onglet Cluster) montre chaque secondaire (version, dernier inventaire, dernière erreur, tâche en cours) avec trois boutons : **Scanner**, **Redémarrer**, **Mettre à jour**. Le secondaire n'ouvre toujours aucun port : c'est lui qui vient chercher ses tâches chez le principal, une fois par minute. La liste est fermée, jamais une commande libre : un inventaire tout de suite, le redémarrage de `argonis-secondary`, la mise à jour vers la dernière release officielle de GitHub vérifiée par SHA-256 (le principal ne fournit ni adresse ni fichier). Chaque demande n'est remise qu'une fois, et abandonnée si le secondaire ne l'a pas prise sous 10 minutes. Un principal compromis pourrait donc faire scanner, redémarrer ou mettre à jour les secondaires, jamais y exécuter son propre code. `ARGONIS_REMOTE_CONTROL=false` dans `/etc/argonis/secondary.env` coupe ce pilotage sur une machine (le bouton affiche alors « pilotage indisponible »). Un secondaire antérieur au pilotage se met à jour une fois à la main (`sudo argonis update`).

Les conteneurs Coolify déployés sur un serveur distant sont rattachés à leur application comme ceux du principal : le collecteur du principal mémorise la liste des ressources Coolify, et chaque inventaire reçu y est comparé. Le jeton Coolify reste sur le principal.

### Sécurité du lien

Les secondaires appellent le principal en HTTPS sur un port dédié (8485 par défaut), servi par le processus sans privilèges du dashboard :

- **TLS 1.3 uniquement**, avec l'échange de clés hybride post-quantique X25519MLKEM768 ;
- **certificat épinglé** : le principal génère un certificat auto-signé, et son empreinte SHA-256 fait partie du jeton d'enregistrement (comme pour K3s). Le secondaire refuse tout autre certificat. Pas besoin d'autorité de certification ni de nom de domaine, et pas d'interception possible même sans VPN ;
- **clé par machine** : chaque secondaire génère sa clé Ed25519 sur place (`/var/lib/argonis/node.key`, 0600), qui ne quitte jamais la machine. Chaque envoi est signé et horodaté (5 min de tolérance, gardez NTP actif) ;
- **jeton d'enregistrement** valable 1 h et réutilisable pendant ce temps, pour ajouter plusieurs machines d'un coup. Seule son empreinte est stockée. Un nom de machine déjà pris ne peut pas être repris avec une autre clé ;
- **cloisonnement** : l'inventaire d'une machine ne peut ni lire ni modifier celui d'une autre, et la taille des envois est bornée ;
- **révocation** : `argonis node revoke <nom>` refuse les envois de la machine et retire ses cibles.

Ouvrez le port 8485 du principal **aux seules adresses IP des secondaires** (pare-feu du VPS ou de l'hébergeur). Un VPN reste possible : mettez alors l'adresse VPN dans `ARGONIS_INGEST_LISTEN`.

### Mise en place

1. Sur le principal, l'assistant demande « Ouvrir d'autres accès ? » : choisissez **Accueillir d'autres machines** et choisissez l'adresse de la machine vue des autres (`sudo argonis setup` pour le faire après coup).
2. Dans le dashboard, section **Machines**, cliquez **Ajouter une machine** (ou `sudo argonis token` sur le principal). Un jeton `argonis1.…` s'affiche ; il contient l'adresse et l'empreinte du certificat du principal.
3. Sur chaque autre VPS, lancez la même commande d'installation, choisissez **Secondaire** et collez le jeton. Le secondaire s'enregistre, écrit `/etc/argonis/secondary.env`, démarre `argonis-secondary` et envoie son premier inventaire. Il apparaît dans le dashboard sous une minute.

   Sans question : `curl … | sudo sh -s -- secondaire --token argonis1.…` (commande donnée sous « En une commande » dans le dashboard).

Le secondaire envoie un inventaire toutes les heures (`ARGONIS_SCAN_INTERVAL`) ; seules les images nouvelles sont analysées et transmises. Une machine muette depuis plus de trois intervalles est signalée **silencieuse** en haut du dashboard. Le bouton « Analyser maintenant » ne relance que le principal, puisque les secondaires ne reçoivent pas d'ordres.

Mise à jour d'un secondaire : relancez la commande d'installation et choisissez « Mettre à jour » ; l'enregistrement est conservé. `argonis node list` affiche la version de chaque machine.

## Application desktop et appairage

L'application desktop (dossier `desktop/`) lit Argonis à distance sans passer par le dashboard web. L'API qu'elle utilise est décrite dans [docs/api.md](docs/api.md).

- **Activer** : répondez **Oui** à « Activer l'accès pour l'application desktop ? » dans l'assistant (`sudo argonis setup`), ou mettez `ARGONIS_API_LISTEN=0.0.0.0:8486` dans `/etc/argonis/argonis.env` puis `sudo systemctl restart argonis-web`. Ce port peut être ouvert plus largement que celui des secondaires, puisque rien n'y est lisible sans appareil confirmé.
- **Appairer** : bouton **Appairer un appareil** dans le dashboard (ou `sudo argonis device pair`, qui affiche le QR code dans le terminal). Scannez le QR code ou collez le lien dans l'application. Il sert une seule fois et expire après 10 min.
- **Confirmer** : l'application et le dashboard affichent le même code à 6 chiffres. S'ils correspondent, cliquez **Confirmer**.
- **Sécurité** : l'appareil génère sa clé age **post-quantique** (ML-KEM-768 + X25519) et n'envoie que la clé publique. Chaque connexion commence par un défi chiffré pour cette clé, et seul l'appareil peut y répondre. La session dure 15 min, et le certificat du serveur est épinglé dans le QR code. L'API ne renvoie que des synthèses, jamais les inventaires bruts ni les secrets ; l'appareil peut aussi régler les alertes, connecteurs et mises à jour du serveur (voir [docs/api.md](docs/api.md)).
- **Révoquer** : bouton **Révoquer** du dashboard, `argonis device revoke <id>`, ou « Oublier ce serveur » dans l'application.

## Installation sur le serveur Coolify

Prérequis : Linux amd64 ou arm64, Docker (déjà là avec Coolify), systemd, `curl`.

```sh
curl -fsSL https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo sh
```

Le script télécharge la dernière release, vérifie sa somme SHA-256, installe `/usr/local/bin/argonis`, puis lance l'**assistant** : des questions à choix, aux flèches, sans option à retenir.

![Assistant d'installation](docs/images/assistant.png)

- **Rôle** : principal (première machine : base, dashboard, collecteur) ou secondaire (rejoindre un principal avec un jeton).
- **Nom** de la machine : son nom d'hôte, sans question (demandé seulement s'il ne convient pas).
- **Coolify** : la question n'est posée que s'il tourne sur la machine (un Coolify distant se relie dans le dashboard). Collez un jeton d'API (**Keys & Tokens → API tokens**, permission **read**) ; l'assistant vérifie qu'il est accepté. Si l'API est désactivée : **Settings → Advanced → API Access**.
- **Dashboard** : local par tunnel SSH (recommandé), ou sur le réseau avec un mot de passe généré ou choisi.
- **Alertes** : Discord, Slack, ntfy ou un webhook, essayées aussitôt ; le seuil reste « urgent » (il se règle dans le dashboard).
- **Autres accès** : non par défaut ; secondaires, application desktop ou les deux, puis l'adresse de la machine vue des autres (IP détectées proposées).
- **Récapitulatif**, puis installation : utilisateur `argonis`, `/etc/argonis/*.env` aux bons droits, services systemd. À la fin, l'assistant affiche la commande du tunnel SSH et, si besoin, le jeton pour ajouter une machine.

**La suite se fait dans le dashboard**, sans retour au terminal : la vue d'ensemble d'une installation neuve propose, une étape à la fois et dans l'ordre, ce qui manque encore (une destination d'alerte, l'adresse du dashboard, vos dépôts, le contrôle d'intrusion). Chaque étape se fait sur la carte ou sur un seul onglet, se passe d'un clic (« Plus tard ») et disparaît une fois faite ; la page reste entière autour.

**La même commande met à jour** : l'assistant propose « Mettre à jour en gardant la configuration » ou « Reconfigurer » (l'ancienne configuration est gardée en `.bak`). Échap quitte sans rien modifier, et `sudo argonis setup --dry-run` pose les questions sans rien toucher.

Sans terminal (script, Ansible) : `curl … | sudo sh -s -- --yes` garde la configuration existante, ou installe un principal par défaut (local, sans Coolify). Pour une version précise : `ARGONIS_VERSION=v0.2.0`. Pour seulement télécharger et vérifier : `ARGONIS_DOWNLOAD_ONLY=1`.

Le dépôt est public : aucun jeton n'est nécessaire. (Pour un fork privé, passez `GITHUB_TOKEN` : jeton fin limité au dépôt, permission **Contents : Read-only**.)

Une première analyse démarre aussitôt. Elle prend quelques minutes si beaucoup d'images tournent ; les suivantes ne relisent que les nouvelles images.

### Mettre à jour

```sh
sudo argonis update            # installe la dernière release et redémarre les services
argonis update --check         # dit seulement s'il y a une version plus récente
sudo argonis update --version v0.3.0
sudo argonis restart           # redémarre les services Argonis de cette machine
sudo argonis status            # une ligne par service : en marche, version, dernière analyse, base
```

`argonis status` ne modifie rien et répond même base occupée : le collecteur publie un signe de vie chaque minute, le dashboard répond à `/healthz` sans lire la base. Code 1 si un service ne répond pas.

La commande télécharge la release GitHub, vérifie sa somme SHA-256, contrôle que le nouveau binaire démarre, le remplace atomiquement, puis relance l'assistant en mode `--yes` (configuration conservée, unités systemd réécrites, services redémarrés). Elle marche aussi sur les secondaires. Si le binaire est déjà à jour mais qu'un service tourne encore sur l'ancien (redémarrage raté), `argonis update` le redémarre. Le bouton **Redémarrer** de l'onglet Mises à jour des réglages fait la même chose que `sudo argonis restart`, mené par le collecteur dans une unité temporaire (`journalctl -u argonis-restart`).

Le dashboard vérifie toutes les 6 h s'il existe une version plus récente et affiche alors un bandeau **Mettre à jour** : le clic dépose une demande que le collecteur (root) exécute dans une unité systemd temporaire (`journalctl -u argonis-update`).

**Plusieurs machines** : le principal annonce sa version aux secondaires à chaque envoi d'inventaire (toutes les heures). Un secondaire dont la version est plus ancienne lance alors son propre `argonis update`. Ce n'est pas un ordre : il ne télécharge que la dernière release officielle de GitHub, vérifiée par SHA-256, jamais une adresse ou un fichier fourni par le principal. Mettre à jour le principal depuis le dashboard met donc à jour tout le cluster en moins d'une heure. `ARGONIS_FOLLOW_PRIMARY=false` désactive ce suivi.

`ARGONIS_GITHUB_TOKEN` (facultatif) relève la limite de l'API GitHub, utile avec beaucoup de machines. Une version se publie avec `git tag v0.2.1 && git push origin v0.2.1`.

### Depuis les sources

Go 1.27 ou plus récent :

```sh
git clone https://github.com/LightInn/argonis.git && cd argonis
make build            # ou make build-arm64
sudo ./deploy/install.sh ./argonis   # installe le binaire et lance l'assistant
```

### Brancher Coolify plus tard

`sudo argonis setup`, « Reconfigurer », puis « Relier Argonis à Coolify ». À la main : `ARGONIS_COOLIFY_URL` et `ARGONIS_COOLIFY_TOKEN` dans `/etc/argonis/collector.env` (`http://127.0.0.1:8000` est l'adresse par défaut de Coolify sur l'hôte), puis `sudo systemctl restart argonis-collector`.

Sans Coolify, Argonis fonctionne quand même : les conteneurs apparaissent sous leur nom Docker.

Pour redéployer depuis Argonis (bouton « Redéployer dans Coolify » sur les gestes d'image et de reconstruction d'une ressource Coolify) : un second jeton avec la seule permission « deploy », de préférence dans `/etc/argonis/collector.env` (`ARGONIS_COOLIFY_DEPLOY_TOKEN`, lu par le seul collecteur ; saisi dans Réglages › Connecteurs, il est dans la base, que le dashboard lit aussi), et l'interrupteur, désactivé par défaut. Il faut un mot de passe ou une passkey : ni un dashboard ouvert sans connexion ni une session de lecture ne voient le bouton. Chaque demande est confirmée, revérifiée par le collecteur contre le plan d'action, exécutée par lui et notée au journal (qui, quoi, quand, résultat).

### Ouvrir le dashboard

Par défaut il n'écoute que sur `127.0.0.1:8484`. Le plus simple est un tunnel SSH depuis votre poste :

```sh
ssh -L 8484:127.0.0.1:8484 votre-serveur
# puis http://localhost:8484
```

Sans passkey ni mot de passe, cette écoute locale laisse entrer sans connexion qui est sur la machine. Argonis reconnaît un proxy inverse à ses en-têtes (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`…) et lui demande alors la connexion. Un proxy qui n'en ajoute aucun ne se reconnaît pas : nginx avec un simple `proxy_pass` sans `proxy_set_header`, ou un relais TCP comme socat ou stunnel. **Derrière un proxy, quel qu'il soit, enregistrez une passkey ou définissez un mot de passe** : c'est la seule vraie protection.

Pour y accéder par un VPN (Tailscale, WireGuard), recommandé par la synthèse, mettez l'adresse VPN du serveur dans `ARGONIS_LISTEN` et protégez-le par des **passkeys** (ci-dessous) ou un mot de passe dans `/etc/argonis/web.env` (`ARGONIS_PASSWORD`, utilisateur HTTP `argonis`). Sur une adresse non locale sans mot de passe, le dashboard est **fermé** : seule la page de connexion répond, le temps d'enregistrer la première passkey. Ne l'exposez pas directement sur Internet : il liste toutes les faiblesses de la machine.

### Connexion par passkey

Une passkey (WebAuthn : empreinte, visage, code du téléphone, clé de sécurité) remplace le mot de passe. La première ne peut pas être enregistrée par n'importe qui : il faut un code à usage unique émis **sur le serveur**.

```sh
sudo argonis passkey add       # affiche un code XXXX-XXXX-XXXX-XXXX, valable 15 minutes
```

Ouvrez `/connexion`, collez le code, nommez la passkey et suivez le navigateur : la session s'ouvre. Les suivantes s'ajoutent depuis **Réglages → Accès** (sans code, depuis une session ouverte par passkey), où elles sont listées et révocables ; en ligne de commande : `argonis passkey list` et `argonis passkey revoke <id>` (ses sessions sont fermées aussitôt). Les sessions ouvertes sont listées au même endroit, chacune fermable ; `argonis passkey sessions [--close <id> | --close-all]` fait de même sur le serveur. Passkey perdue : voir [Sécurité d'Argonis](docs/securite.md#passkey-perdue).

- **Adresse** : une passkey vaut pour un domaine et exige HTTPS. Argonis prend le domaine de l'adresse du dashboard (réglage « Adresse du dashboard », `ARGONIS_DASHBOARD_URL`, à défaut `ARGONIS_PUBLIC_URL`) ; mettez le dashboard derrière un proxy inverse en HTTPS sur ce domaine. Par un tunnel SSH, `http://localhost:8484` fonctionne aussi (domaine `localhost`, passkeys distinctes). Sans adresse utilisable, la page de connexion dit ce qui manque.
- **Session** : cookie `HttpOnly`, `Secure`, `SameSite=Lax` (un lien d'alerte ouvre la faille sans redemander la passkey), jeton gardé haché en base ; elle expire après 7 jours sans visite et 30 jours au plus. Sans session, la page demandée est retenue et rouverte après la connexion. « Se déconnecter » est dans Réglages → Accès.
- **Mot de passe** : `ARGONIS_PASSWORD` fonctionne comme avant (HTTP Basic, scripts compris) tant qu'aucune passkey n'existe pour **le domaine déclaré du dashboard**. Une passkey `localhost` (tunnel SSH) ne le coupe jamais. Dès qu'une passkey existe pour ce domaine, il est refusé à toutes les adresses, sauf avec `ARGONIS_PASSWORD_FALLBACK=true` (lien « connexion par mot de passe » sur la page de connexion ; une session par mot de passe ne peut ni révoquer une passkey ni en ajouter une sans code). Le formulaire d'enregistrement le dit avant. Pour revenir au mot de passe : `sudo argonis passkey revoke <id>`, ou le repli. Le cookie de session n'est posé qu'en HTTPS : servi en HTTP simple (`http://<ip>:8484`), le dashboard redemande le mot de passe par l'invite du navigateur (HTTP Basic), qui le renvoie ensuite à chaque requête, en clair sur le réseau. Préférez un proxy inverse en HTTPS, un VPN ou un tunnel SSH ; les filtres de dossier et d'étiquette, eux, tiennent aussi en HTTP.
- **Journal des accès** : Réglages › Accès montre les dix derniers événements (connexions, échecs, passkeys ajoutées ou révoquées) ; une passkey ajoutée ou une connexion depuis une adresse jamais vue part en alerte `#ACCES`.
- **Lecture seule** : pour un collègue, Réglages › Accès crée un code d'invitation (ou `sudo argonis passkey add --lecture`) ; sa passkey ouvre les pages d'état, jamais les réglages, la page Accès ni le suivi, et le serveur refuse toute écriture. Elle ne coupe pas le mot de passe.
- **Tentatives** : au-delà de 10 échecs en 5 minutes (mot de passe, code ou passkey), l'adresse attend la fin de la fenêtre ; une adresse IPv6 compte pour son /64. Une adresse garde au plus 4 demandes de connexion en cours. Derrière un proxy de la même machine, ou d'un réseau listé dans `ARGONIS_TRUSTED_PROXIES`, l'adresse retenue est la dernière de `X-Forwarded-For` qui n'est pas un proxy. Quand plus de 4 096 adresses sont suivies, les nouvelles partagent le compteur de leur réseau (/24 en IPv4, /48 en IPv6).
- Les envois du dashboard exigent l'en-tête `HX-Request` (qu'un autre site ne peut pas poser) et sont refusés si le navigateur les signale venus d'un autre site (`Sec-Fetch-Site`).

## Configuration

Toutes les options sont des variables d'environnement, lues depuis `/etc/argonis/*.env`.

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `ARGONIS_DB` | `/var/lib/argonis/argonis.db` | base SQLite |
| `ARGONIS_LISTEN` | `127.0.0.1:8484` | adresse du dashboard |
| `ARGONIS_TRUSTED_PROXIES` | | réseaux des proxys inverses hors de la machine (ex. `172.16.0.0/12` pour Traefik ou Coolify dans Docker) : leur `X-Forwarded-For` est cru et leurs connexions ne sont pas limitées par adresse |
| `ARGONIS_PASSWORD` / `ARGONIS_PASSWORD_FILE` | vide | mot de passe HTTP Basic du dashboard, tant qu'aucune passkey n'existe pour le domaine déclaré du dashboard |
| `ARGONIS_PASSWORD_FALLBACK` | `false` | garde le mot de passe valable en secours une fois une passkey enregistrée pour le domaine du dashboard |
| `ARGONIS_SCAN_INTERVAL` | `1h` | inventaire complet (principal) ou envoi (secondaire) |
| `ARGONIS_MATCH_INTERVAL` | `30m` | correspondance OSV seule |
| `ARGONIS_NODE_NAME` | nom d'hôte | nom de la machine dans le dashboard |
| `ARGONIS_INGEST_LISTEN` | vide | réception des secondaires, ex. `0.0.0.0:8485` (principal) |
| `ARGONIS_PUBLIC_URL` | vide | adresse du lien vue des secondaires, reprise dans la commande d'ajout |
| `ARGONIS_TLS_DIR` | `/var/lib/argonis/tls` | certificat du lien et de l'API (principal) |
| `ARGONIS_API_LISTEN` | vide | API de l'application desktop, ex. `0.0.0.0:8486` (principal) |
| `ARGONIS_API_URL` | déduite | adresse de l'API mise dans le QR code |
| `ARGONIS_PRIMARY_URL`, `ARGONIS_PRIMARY_PIN` | écrits par `secondary join` | adresse et empreinte du principal (secondaire) |
| `ARGONIS_NODE_KEY` | `/var/lib/argonis/node.key` | clé de la machine (secondaire) |
| `ARGONIS_COOLIFY_URL` | vide | instance Coolify |
| `ARGONIS_COOLIFY_TOKEN` / `ARGONIS_COOLIFY_TOKEN_FILE` | vide | jeton d'API Coolify (lecture) |
| `ARGONIS_COOLIFY_DEPLOY` | `false` | bouton « Redéployer dans Coolify » sur les gestes d'image et de reconstruction |
| `ARGONIS_COOLIFY_DEPLOY_TOKEN` / `ARGONIS_COOLIFY_DEPLOY_TOKEN_FILE` | vide | jeton Coolify distinct, permission « deploy » seule, pour ce bouton ; à mettre ici plutôt qu'en Réglages (la base est lisible par le dashboard) |
| `ARGONIS_DOCKER` | `true` | inventaire des conteneurs |
| `ARGONIS_WEBHOOKS` | vide | destinations des alertes, séparées par des espaces (`discord:`, `slack:`, `ntfy:`, `json:` facultatifs) — dans `collector.env` |
| `ARGONIS_NOTIFY_MIN` | `urgent` | seuil des alertes : `urgent`, `haute`, `moyenne` |
| `ARGONIS_NOTIFY_PATCH` | `true` | obsolète, sans effet : correctifs et nouvelles versions vont au journal et à la page des mises à jour, jamais en message |
| `ARGONIS_AUTO_UPDATE` | `false` | installer seul les nouvelles versions officielles |
| `ARGONIS_SOBER` | `false` | mode sobre pour tous : ni paysage, ni animation, ni graphique décoratif |
| `ARGONIS_DASHBOARD_URL` | vide | lien ajouté aux alertes |
| `ARGONIS_REPORT` | `true` | rapport de la semaine, même quand tout va bien |
| `ARGONIS_REPORT_DAY` / `ARGONIS_REPORT_HOUR` | `lundi` / `9` | jour et heure (du serveur) du rapport |
| `ARGONIS_REPORT_WEBHOOK` | vide | destination dédiée au rapport (vide : celles des alertes) |
| `ARGONIS_KEV_URL` | miroir GitHub de la CISA | catalogue KEV ; `off` pour désactiver |
| `ARGONIS_EPSS_URL` | `https://api.first.org/data/v1/epss` | scores EPSS ; `off` pour désactiver |
| `ARGONIS_NVD_URL` | API CVE 2.0 du NIST | scores CVSS des avis qui n'en ont pas ; `off` pour désactiver |
| `ARGONIS_EOL_URL` | API d'endoflife.date | fins de support et dernières versions des services de l'hôte (PostgreSQL, MongoDB…) ; `off` pour désactiver |
| `ARGONIS_DEBIAN_TRACKER_URL` | export JSON du suivi de sécurité de Debian | failles que Debian ne corrigera pas ou reporte (no-dsa, ignored, postponed, fin de suivi), lues une fois par jour et rangées avec la raison de Debian ; `off` pour désactiver |
| `ARGONIS_UBUNTU_TRACKER_URL` | préfixe des fiches par CVE du suivi de sécurité d'Ubuntu | failles qu'Ubuntu ne corrigera pas ou reporte (ignored, deferred ; la fin de support d'une version ne range rien), lues une CVE à la fois pour les seules failles sans correctif des paquets Ubuntu (200 au plus par analyse, relues chaque semaine) ; `off` pour désactiver |
| `ARGONIS_NVD_KEY` / `ARGONIS_NVD_KEY_FILE` | vide | clé d'API NIST facultative (40 CVE par passage au lieu de 5) |
| `ARGONIS_FEEDS` | vide | flux RSS ou Atom de veille, séparés par des espaces |
| `ARGONIS_CLUSTER_NAMESPACE` | `argonis` | espace de noms de la release Helm d'Argonis : sur un agent k3s, seul un Argonis de cet espace lui fait céder ses pods |
| `ARGONIS_CLUSTER_NAME` | empreinte de l'autorité du cluster (`k8s-1a2b3c4d`) | nom du cluster Kubernetes porté par ses pods (chart Helm : `clusterName`) ; avec plusieurs clusters, les projets des pods en sont suivis |
| `ARGONIS_K3S` | `auto` | pods du nœud Kubernetes de la machine : k3s, RKE2, k0s, MicroK8s, kubeadm (`auto` : kubeconfig détecté, voir [K3s](#k3s--argonis-installé-sur-un-nœud)) |
| `ARGONIS_INCUS` | `auto` | inventaire des instances Incus (`auto` : socket détecté) |
| `ARGONIS_INCUS_SOCKET` | `/var/lib/incus/unix.socket` | socket de l'API Incus |
| `ARGONIS_INCUS_PROJECT` | vide | projet Incus à inventorier ; vide : tous |
| `ARGONIS_PROXMOX` | `auto` | conteneurs LXC d'un nœud Proxmox VE (`auto` : `/etc/pve` présent et jeton donné) |
| `ARGONIS_PROXMOX_URL` | `https://127.0.0.1:8006` | API du nœud (certificat signé par `/etc/pve/pve-root-ca.pem`, ou exactement `/etc/pve/local/pveproxy-ssl.pem`) |
| `ARGONIS_PROXMOX_IGNORE` | vide | invités laissés de côté (numéros ou noms) ; réglage `connectors.proxmox_ignore` |
| `ARGONIS_PROXMOX_TOKEN` / `ARGONIS_PROXMOX_TOKEN_FILE` | vide | jeton d'API Proxmox en lecture seule (`utilisateur@royaume!nom=secret`) ; réglage `connectors.proxmox_token` |
| `ARGONIS_HOST_ROOT` | `/` | racine du système à inventorier |
| `ARGONIS_INTRUSION_INTERVAL` | `24h` | fréquence du contrôle d'intrusion (au moins `1h`) ; `off` pour le couper |
| `ARGONIS_INTRUSION_HOUR` | `3` | heure creuse de lancement (0 à 23, heure du serveur) |
| `ARGONIS_INTRUSION_ALERT_MIN` | `haute` | gravité minimale pour alerter : `critique`, `haute`, `moyenne`. Un message par machine et par contrôle, pour une règle absolue ou un écart à la référence validée ; un seul pour tout le parc à la mise en route et après une mise à jour d'Argonis |
| `ARGONIS_FOLDERS` | vide | règles des dossiers, une par ligne : `client-a=project:shop*,node:db1*` (voir [Dossiers](#dossiers-et-étiquettes)) |
| `ARGONIS_LABELS` | vide | règles des étiquettes, même forme : `env:prod=namespace:prod*` |
| `ARGONIS_TMP_DIR` | `/var/lib/argonis/tmp` | export temporaire des images (prévoir la taille de la plus grosse image) |
| `ARGONIS_OSV_URL` | `https://api.osv.dev` | API OSV |
| `ARGONIS_DEBUG` | vide | journaux détaillés, y compris ceux de SCALIBR |

## Commandes

```sh
sudo argonis setup              # assistant d'installation (principal ou secondaire), aussi pour reconfigurer
sudo argonis setup --dry-run    # mêmes questions, rien n'est modifié

# Principal
argonis collect                 # le collecteur (service argonis-collector)
argonis serve                   # dashboard et réception des secondaires (service argonis-web)
argonis scan                    # une analyse complète immédiate, résumé dans le terminal (root)
argonis token [--ttl 1h]        # jeton pour ajouter des machines
argonis node list               # machines, dernier envoi, version
argonis node revoke <nom>       # révoque une machine
argonis device pair             # QR code d'appairage dans le terminal
argonis device list             # appareils appairés
argonis device approve|revoke <id>
sudo argonis passkey add        # code à usage unique pour enregistrer une passkey du dashboard
argonis passkey list            # passkeys du dashboard
argonis passkey revoke <id>     # révoque une passkey et ferme ses sessions
argonis notify test             # message de test vers chaque destination d'alerte
argonis mcp                     # serveur MCP en lecture seule (stdin/stdout)
argonis export --format csv     # les failles pertinentes en CSV (ou json ; --all : tout ; --sep ';' pour Excel ; --dossier nom)
argonis export --format md --dossier client-a   # l'état du dossier en Markdown, à coller dans un ticket

# CI, sans serveur (voir docs/ci.md)
argonis check .                 # analyse le projet ; code 3 si une faille corrigeable ou exploitée dépasse le seuil
argonis check --image app.tar --min haute --format sarif --output argonis.sarif

# Secondaire
argonis secondary join --token argonis1.… [--join https://vps1:8485] [--name vps2]
argonis secondary run           # le service argonis-secondary
sudo argonis secondary status   # vérifie le lien : principal joignable, certificat, machine reconnue
sudo argonis scan               # sur un secondaire : envoie un inventaire au principal tout de suite

argonis version
```

Les commandes `token`, `node` et `device` lisent d'elles-mêmes `/etc/argonis/argonis.env` ; lancez-les avec `sudo`.

Pour tester sans rien installer : `sudo ARGONIS_DB=./argonis.db ARGONIS_TMP_DIR=/tmp ./argonis scan`.

Journaux : `journalctl -u argonis-collector -f`, `journalctl -u argonis-web -f`, et sur un secondaire `journalctl -u argonis-secondary -f`. Le secondaire envoie d'abord l'hôte et la liste des conteneurs (la machine apparaît tout de suite au principal), puis les images par lots de 5 ; un échec est signalé au principal, qui l'affiche sous le nom de la machine silencieuse.

Mise à niveau depuis la v0.1 : la base est migrée automatiquement ; l'inventaire repart de zéro à la première analyse (les cibles sont désormais rattachées à une machine).

## Plan d'action

La vue d'ensemble part de ce que vous pouvez faire. Une carte montre chaque projet comme une île, une case par cible, colorée selon l'action la plus pressante (maintenant, important, à prévoir, rien à faire). Viennent ensuite les actions **à faire maintenant** (elles corrigent une faille pertinente exploitée en vrai ou urgente), puis les autres, regroupées par projet. Chaque action dit combien de failles elle corrige et ce qu'il en reste sur ces cibles après coup, et comment la faire :

| Origine des failles | Action proposée |
|---|---|
| Paquets système de l'hôte | mettre à jour les paquets (`apt`, `apk`, `dnf`, `zypper`) |
| Image utilisée telle quelle (runner, base de données…) | passer à une version plus récente de l'image (« jusqu'à N » : cela dépend de ce que l'éditeur a intégré), redéployer depuis Coolify |
| Paquets système ou fournis par l'image de base d'une image que vous construisez | reconstruire sans cache, ou monter la ligne `FROM` |
| Dépendance déclarée par votre projet | la monter à la version qui corrige tout (`npm install x@4.20.0`, `go get`, `cargo add`…) |
| Dépendance indirecte (lockfile) | mettre à jour les dépendances directes qui la tirent, ou rafraîchir le lockfile |
| Bibliothèque standard de Go | recompiler avec une version de Go plus récente |

L'action dit aussi **où** agir, selon le déploiement de la cible :

| Déploiement | Ce que propose l'action |
|---|---|
| Coolify | « Redeploy » (sans cache pour l'image de base), lien vers la ressource |
| docker compose | `cd <dossier> && docker compose pull <service> && docker compose up -d <service>` |
| Kubernetes, manifeste appliqué à la main | `kubectl -n <ns> set image deployment/<nom> <conteneur>=<image>:<tag>`, ou `rollout restart` pour un tag flottant |
| Release Helm (chart tiers) | monter **le chart**, pas l'image : `helm upgrade <release> <dépôt>/<chart> --reuse-values --version <x>` |
| Flux (`HelmRelease`, `Kustomization`), Argo CD | changer la version **dans le dépôt GitOps** (pas dans le cluster, l'outil la remettrait), puis `flux reconcile …` / `argocd app sync …` |
| Instance Incus | `incus exec [--project p] <instance> -- sh -c 'apt update && apt upgrade -y'` |

Quand vos machines se mettent à jour par Ansible, Terraform ou un script, la commande `apt` générique n'est pas la bonne. Le réglage **Mise à jour des machines (commandes)** (`host.update_commands`, Paramètres › Analyses) donne la vôtre, une ligne par machine : `infra=./cli.sh update host` pour l'hôte, `infra.dev.dev-manager-01=./cli.sh update dev` pour une VM, ou `*=…` pour toutes. Le nom peut être celui de la cible, son nom de nœud tel que l'affichent le dashboard et le MCP (`infra.dev.dev-manager-01`) ou l'identifiant de la cible ; une ligne sans `=` est refusée à l'enregistrement. La commande s'affiche partout (dashboard, API, MCP) : n'y mettez aucun secret. L'action d'hôte l'affiche alors à la place de `apt`, avec le rappel de redémarrer si le noyau change.

Quand la version est écrite dans un dépôt surveillé (`ARGONIS_BUMP_REPOS` : manifestes, values Helm, `HelmRelease`, Dockerfile…), l'action donne le fichier et la ligne avec un lien direct, et `argonis bump apply <dépôt> --pr` (le nom du dépôt suffit) réécrit ces lignes et ouvre la demande de fusion. Pour votre propre application, l'action rappelle de publier l'image (sur Harbor par exemple) puis d'en monter le tag dans le dépôt.

Deux applications construites depuis le même dépôt (production et préproduction, répliques) partagent leurs actions. Les failles sans version corrigée publiée ne sont pas listées : elles sont comptées « en attente d'un correctif », consultables dans **Failles**. Seule exception : une faille exploitée en vrai sur une cible exposée, pour laquelle l'action est de réduire l'exposition en attendant. La page de chaque cible reprend ses actions.

Directe ou indirecte : l'inventaire lit les manifestes et lockfiles (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements*.txt`, `Pipfile`, `go.mod`, `composer.json`, `Cargo.toml`, `Gemfile`, `pom.xml`) pour savoir quels paquets votre projet déclare et quelles dépendances directes tirent les autres.

## Priorisation et alertes

![Constats triés par priorité](docs/images/priorite.png)

Les constats sont triés par **priorité** (0 à 100) :

| Signal | Points |
|---|---|
| Gravité CVSS × 4 (à défaut de score, une valeur selon le niveau) | jusqu'à 40 |
| Faille du catalogue **KEV** : exploitée en conditions réelles | +30 |
| **EPSS** : probabilité d'exploitation dans les 30 jours (plein à 50 %) | jusqu'à +20 |
| Cible **exposée** : port public ou domaine Coolify | +10 |

Niveaux : **urgent** à partir de 70, **haute** à 50, **moyenne** à 30, **basse** en dessous. Une faille critique sur une base interne passe ainsi après une faille haute exploitée sur une application publique. Les filtres « priorité » et « exploitées (KEV) » du dashboard s'appuient dessus.

Le catalogue KEV (lu sur le [miroir GitHub officiel de la CISA](https://github.com/cisagov/kev-data)) et les scores EPSS des CVE présentes sont actualisés une fois par jour par le collecteur. Une source injoignable est signalée dans le dashboard sans bloquer l'analyse.

**Alertes** : l'assistant (`sudo argonis setup`) demande où les envoyer et envoie un message de test. Elles se règlent ensuite depuis le dashboard (onglet **Paramètres → Alertes**) ou l'application desktop, sans redémarrer ; `ARGONIS_WEBHOOKS` dans `/etc/argonis/collector.env` reste possible et les destinations ajoutées dans le dashboard s'y additionnent. `sudo argonis notify test` envoie un message d'essai. Après chaque analyse, chaque destination reçoit **un message** qui liste les failles nouvelles au-dessus du seuil **sur lesquelles vous pouvez agir**, une alerte par faille ou par geste qui en corrige plusieurs (10 au plus, puis « et N autres ») : une version corrigée est publiée, ou la faille est exploitée en vrai sur une cible exposée (réduire l'exposition en attendant). Une faille sans correctif n'alerte pas tant qu'il n'y a rien à faire ; elle est signalée le jour où le correctif sort.

```
ARGONIS [9.8/10] #RCE - perso / blog
Exécution de code à distance dans le module X
https://argonis.exemple.fr/vulns/CVE-2026-1234 (ouverte)
```

- `[9.8/10]` : score CVSS de la faille (`?` s'il n'existe pas).
- `#TAG` : l'impact. `#RCE` perte de contrôle du projet, `#TAKEOVER` prise de contrôle (contournement d'authentification, élévation de privilèges), `#CLIENT` attaque des clients du site (XSS, paquet malveillant, vol de session ou de cryptomonnaie), `#DB` base de données (injection), `#LEAK` fuite de données, `#CORRUPTION` corruption (écriture de fichiers ou de mémoire), `#BLACKOUT` interruption de service (déni de service, plantage), `#VULN` sans catégorie identifiée. C'est une **heuristique sur le texte de la fiche** : elle titre et trie, elle n'écarte jamais une faille.
- `projet` : la cible touchée (« projet / application » Coolify, sinon le nom du conteneur ou de l'hôte), `a, b +3` quand plusieurs.
- Le lien ouvre la fiche du dashboard (versions touchées, version corrigée, où elle vous touche) ; sans `ARGONIS_DASHBOARD_URL` / adresse du dashboard dans les Paramètres, il pointe vers osv.dev.
- `(statut)` : `alerte` annoncée sans CVE pour l'instant (avis de sécurité, paquet malveillant), `ouverte` CVE publiée sans correctif, `patchée` un correctif existe.

**Peu d'alertes, seulement quand on peut agir maintenant.** Un message ne part que si la faille est pertinente, au-dessus du seuil, **et** qu'elle est exploitée en vrai (KEV) ou exposée, **avec** un correctif publié (ou, sans correctif, exploitée sur une cible exposée). Une faille grave mais ni exploitée ni exposée attend la maintenance : elle est dans le dashboard, pas dans votre poche. Au plus **un message par jour** et par destination : le reste est regroupé dans le suivant, sauf une faille exploitée **et** exposée, qui part tout de suite. Les nouvelles versions d'images et de charts ne déclenchent jamais de message (page *Mises à jour*).

Une faille n'est signalée qu'une fois par destination, **même si elle apparaît sur une autre cible** (nouvel environnement, pod de plus), sauf si sa priorité monte d'un niveau (par exemple quand elle entre dans le catalogue KEV). Une destination en panne est réessayée à l'analyse suivante. Le bruit (voir *Pertinence*) n'alerte pas.

**Une alerte par geste.** Les failles se rangent sous le geste du plan d'action qui les corrige : une mise à jour d'image qui corrige cent failles nouvelles fait **une** alerte (« Mettre à jour l'image nginx : corrige 100 failles nouvelles, dont CVE-… (exploitée) », lien vers la page Correctifs), au même format, avec le score et l'impact de la plus grave. Un geste déjà annoncé n'est pas réannoncé quand une faille de plus s'y ajoute : seulement s'il devient plus pressant (une faille exploitée, un niveau de plus), ou s'il revient après avoir été fait. Les clients JSON reçoivent `gesture` (l'identifiant du geste) sur ces alertes.

**Rapport de la semaine.** Une fois par semaine (le lundi à 9 h par défaut, réglable dans **Paramètres → Alertes**), chaque destination reçoit un message de dix lignes au plus, à lire sur un téléphone, même quand tout va bien : la preuve qu'Argonis veille. Il ne calcule rien de plus que le dashboard : il lit le plan d'action, l'historique, les machines et les contrôles d'intrusion. Le verdict d'abord, des gestes et jamais des CVE :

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

Trois gestes urgents sont nommés, les autres comptés. La ligne des machines dit ce qui a changé : machines muettes (et depuis quand), au contrôle d'intrusion non vérifié, signaux d'intrusion à examiner, machines ajoutées. Une semaine calme commence par « Rien à faire : toutes les machines répondent et sont vérifiées. » (« et sont vérifiées » seulement quand le contrôle d'intrusion est actif et a vérifié les machines).

Il peut partir vers une destination dédiée, et le bouton **Envoyer le rapport maintenant** l'envoie tout de suite (sans décaler celui de la semaine). Une destination en panne est retentée seule, une fois par heure, sans renvoyer le rapport aux autres ; au créneau suivant, le rapport manqué est abandonné et le résultat affiché sous le bouton le dit. Son format est le sien (jamais `ARGONIS [score/10]`) : un filtre sur les alertes ne le prend pas pour une faille.

### Paramètres modifiables depuis le dashboard et l'application

L'onglet **Paramètres** regroupe : **Alertes** (destinations, seuil, adresse des liens, message d'essai, rapport de la semaine), **Connecteurs** (Coolify, OSV, KEV, EPSS et leur état), **Analyses** (fréquences), **Cluster** (machines, appareils, ajout d'une machine), **Dossiers** (règles de dossiers et d'étiquettes, chacune avec les cibles qu'elle range à sa place dans la liste, et celles déjà rangées ailleurs), **Accès** (passkeys, déconnexion), **Mises à jour** (installation automatique, journal des changements) et **Interface** (mode sobre). Les variables d'environnement donnent les valeurs par défaut ; un réglage enregistré dans la base les remplace et chaque champ dit d'où vient sa valeur. Le collecteur relit les réglages toutes les 10 secondes : aucun redémarrage. Les secrets (adresses d'alerte, jeton Coolify) ne sont jamais réaffichés, ni dans le dashboard ni dans l'API ; un champ secret laissé vide reste inchangé, et « valeur du serveur » revient à l'environnement. Le mot de passe du dashboard et son secours, l'écoute réseau, le socket Docker et les certificats restent réservés à l'environnement. Avec `ARGONIS_AUTO_UPDATE=true` (ou le réglage correspondant), le collecteur installe de lui-même la dernière release officielle, une seule tentative par version. Le **mode sobre** (`ARGONIS_SOBER`, réglage « Interface → Mode sobre », ou pour un seul navigateur ⌘K « Mode sobre ») retire le paysage, les animations, l'effet de verre et les graphiques décoratifs : chaque graphique utile est remplacé par sa phrase, les chiffres et tableaux restent, la navigation devient une barre plate en haut de page.

**Sauvegarde des réglages**, pour installer un second serveur à l'identique : **Paramètres → Version d'Argonis → Télécharger les réglages**, puis « Restaurer » sur l'autre serveur. Le fichier ne contient pas les secrets (jetons, destinations d'alerte) : ils y sont seulement nommés, et ceux du serveur qui restaure sont gardés. Pour les emporter aussi, chiffrés par [age](https://age-encryption.org) :

```sh
sudo argonis settings export --secrets --output reglages.json   # affiche une seule fois la clé AGE-SECRET-KEY-…
sudo argonis settings import reglages.json                      # sur le second serveur : la clé est demandée, sans écho
```

`--recipient age1…` chiffre pour vos propres clés age plutôt qu'une clé créée pour l'occasion, `--key-file` ou `ARGONIS_SETTINGS_KEY` donnent la clé sans terminal, et `import --dry-run` dit ce qui changerait. La restauration remplace les réglages enregistrés : un réglage absent de la sauvegarde revient à la valeur de l'environnement (règles des dossiers comprises), et le message le nomme. Les dossiers choisis cible par cible sur la page Projets ne sont pas des réglages : ils ne sont pas dans la sauvegarde. Une valeur que le dashboard refuserait fait refuser toute la sauvegarde ; des réglages enregistrés illisibles se réparent d'abord (`sudo argonis settings repair`). L'adresse du dashboard (`alerts.dashboard_url`) est restaurée telle quelle : corrigez-la si le second serveur en a une autre.


## Dossiers et étiquettes

Pour ranger une flotte de projets (personnels, clients, travail) : chaque cible peut aller dans un dossier et porter des étiquettes libres. Sans règle, rien ne change à l'écran.

- **Règles** (Réglages → Dossiers, ou `ARGONIS_FOLDERS` / `ARGONIS_LABELS`) : une par ligne, `nom=motif,motif`. Un motif est `project:`, `node:`, `namespace:`, `cluster:`, `image:` ou `name:` suivi d'un nom (`*` pour n'importe quoi, casse ignorée), ou un nom seul comparé à la cible, à l'application Coolify et à la machine. La première règle de dossier qui désigne une cible la range ; une cible porte toutes les étiquettes qui la désignent.
  ```
  client-a=project:shop*,node:db1*
  perso=project:blog,name:vaultwarden
  k3s=cluster:k3s-*
  ```
- **Proposés** : la page Projets propose des rangements tirés de la flotte (un dossier par projet Coolify, par cluster, par espace de noms ou par machine ; `env:prod` et `env:test` d'après les noms qui le disent), acceptés d'un clic : leurs règles s'ajoutent à celles des réglages.
- **Environnement** : l'étiquette `env:prod` relève la criticité d'une cible (+10 de priorité), `env:test` l'abaisse (−15) ; une criticité choisie à la main (critique ou faible) l'emporte.
- **À la main** : sur la page Projets, « Ranger dans un dossier » sous chaque groupe ; le dossier choisi l'emporte sur les règles, les étiquettes s'ajoutent. Un dossier vide rend la main aux règles.
- **Page Projets** : une ligne par dossier, repliable, qui dit combien de gestes il porte et combien sont urgents ; « filtrer » restreint tout le dashboard à ce dossier.
- **Filtre** : `?dossier=nom` (ou `?dossier=-`, les cibles sans dossier) restreint l'Aperçu, À faire, Failles, Projets et l'export ; il suit la navigation jusqu'à « × ». `?etiquette=env:prod` fait de même par étiquette (un clic sur une étiquette de Projets), et se combine avec le dossier. L'API et le MCP acceptent `folder` et `label` (voir [docs/api.md](docs/api.md)), l'export `--dossier` et `--etiquette`.
- **Alertes par dossier** : `https://… dossier=client-a` dans les destinations n'y envoie que les failles de ce dossier (les événements de la flotte, machine silencieuse, veille ou intrusion, ne vont qu'aux destinations sans dossier). Son rapport de la semaine ne parle que du dossier : ses gestes, ses failles corrigées et apparues. `argonis export --dossier client-a` en sort la liste. Un motif `cluster:` vise le cluster Kubernetes d'un pod (sinon la machine qui le porte), et les machines qui sont des nœuds de ce cluster (Argonis installé sur le nœud, ou instance Incus qui porte un k3s).

## Suivre les failles

![Suivi d'une faille](docs/images/suivi.png)

Dans la colonne **Suivi** de chaque faille, « suivre… » ouvre un petit formulaire :

- **en cours** : quelqu'un s'en occupe ; la faille reste affichée et comptée.
- **reportée** 7, 30 ou 90 jours : masquée jusqu'à l'échéance, puis elle revient d'elle-même.
- **risque accepté** et **faux positif** : masqués des listes, des compteurs et des alertes. Une **justification est obligatoire**, car c'est une décision humaine, gardée dans l'historique.
- **à traiter** : rouvre la faille.

Le statut vaut pour la faille sur cette cible, tous paquets confondus. La case « écartées seulement » (et le lien « N écartée(s) ») liste ce qui a été masqué. Une faille suivie qui n'est plus détectée apparaît dans **Suivies et disparues** : c'est en général une correction réussie.

Sur la page d'une cible, **Criticité** ajuste la priorité de toutes ses failles : **critique** +10 (production, données sensibles), **faible** -15 (environnement de test).

### Cycle de vie et options de remédiation

Sous la version corrigée, chaque faille affiche son **étape** : **exposé** (aucune version corrigée publiée), **corrigé en amont** (le correctif existe mais l'image est utilisée telle quelle : c'est à son éditeur de le livrer), **installable** (vous pouvez mettre à jour). Une faille suivie qui disparaît passe **déployé**, puis **vérifié** quand la cible a été réinventoriée sans elle pendant 24 h. Une pré-annonce de la veille est à l'étape **annoncée**.

Le formulaire de suivi propose les **options de remédiation**, la plus adaptée marquée « conseillé » : **mettre à jour** (version cible), **contourner** (contournement extrait de l'avis quand il en décrit un), **réduire l'exposition** (port public, proxy, VPN), **couper** (selon la coupure tolérée), **reporter** (déconseillé pour une faille exploitée ou urgente), **non concerné** (quand la pertinence l'indique). Elles s'appuient sur la **topologie** déclarée sur la page de la cible : son **rôle** (proxy, application, tâches de fond, base de données, cache, infrastructure ; deviné d'après l'image tant qu'il n'est pas fixé) et la **coupure tolérée** (aucune, quelques minutes, plusieurs heures, peut rester arrêtée). L'API (`/api/v1/remediation`) et l'outil MCP `argonis_remediation` donnent les mêmes options.

### Veille : pré-annonces, avis sans CVE, machines silencieuses

L'onglet **Veille** montre ce qui est annoncé avant d'être une faille complète :

- les **flux RSS ou Atom** configurés (`ARGONIS_FEEDS` ou **Paramètres → Connecteurs**) : bulletins d'éditeurs, listes de diffusion publiées en flux (par exemple oss-security : `https://seclists.org/rss/oss-sec.rss`). Ils sont relus toutes les 30 min ; une entrée qui cite un paquet ou une image de l'inventaire déclenche une alerte `ARGONIS [!] #PREANNONCE - paquet`. Le rapprochement se fait par le nom (4 caractères au moins, mots courants exclus) : à vérifier. La première lecture d'un flux n'alerte pas sur son historique. Une liste de diffusion sans flux se branche par une passerelle mail vers RSS ;
- les **avis sans numéro CVE** (avis GitHub, paquets malveillants) qui touchent vos paquets, déjà corrélés par OSV ;
- l'état des **scores NVD** : quand un avis OSV n'a pas encore de score CVSS, le collecteur le demande au NIST (5 CVE par passage sans clé, redemandées toutes les 2 h tant que le NIST ne les a pas notées).

Une machine qui n'envoie plus son inventaire dans les délais (3 intervalles, 15 min au moins) déclenche une seule alerte `ARGONIS [!] #SILENCE - machine`, puis `#RETOUR` quand elle revient.

### Pertinence : réduire le bruit

La gravité brute ne dit pas si la faille vous concerne. Argonis range chaque constat dans un niveau de **pertinence**, distinct de la priorité, et masque par défaut ce qui est **probablement non atteignable** ou **non utilisé** (filtre « Pertinence » ; « N failles masquées » sur la vue d'ensemble, regroupées par paquet avec leur raison). Rien n'est supprimé.

| Constaté (fait observé) | Supposé (hypothèse, jamais appliquée à une faille KEV ni à un paquet vu dans un binaire) |
| --- | --- |
| paquet Go dont le package vulnérable n'est pas dans le binaire (champ `imports` d'OSV comparé aux packages du binaire) ; dépendance du groupe « dev » d'un lockfile ; paquet embarqué dans npm/pip/setuptools ; faille à vecteur local (AV:L/P) dans un conteneur ; faille propre à Windows/macOS ; fichiers du noyau dans un conteneur (il tourne sur le noyau de l'hôte, même si la faille est exploitée ailleurs) ; conteneur arrêté (exited, dead, created : rien ne s'exécute, même une faille exploitée ; il redevient pertinent s'il redémarre) ; paquet installé explicitement par un `RUN apt-get install` (reste pertinent) ; KEV | outil système de la couche de base d'une image (perl, tar, git…) ; fonctionnalité annexe de curl/openssl/glibc/Python citée par la faille (FTP, NTLM, iconv…) ; EPSS < 1 % sur un paquet système de conteneur (hors failles de moins de 30 jours) |

Limites : l'atteignabilité n'est mesurée qu'au niveau du package Go (pas de la fonction), et seulement pour les binaires Go ; pour les autres écosystèmes, un paquet applicatif non marqué « dev » reste pertinent. Les règles « supposées » sont des heuristiques : le bruit se consulte (`?relevance=noise`) et un constat se suit comme les autres. API : champs `relevance` et `relevance_reasons`, voir `docs/api.md`. Les collecteurs plus anciens fonctionnent, mais n'envoient pas les faits observés (dev, binaire Go) : mettez-les à jour pour en profiter.

## Assistant IA (MCP)

`argonis mcp` parle le [Model Context Protocol](https://modelcontextprotocol.io) sur l'entrée et la sortie standard. La base est ouverte **en lecture seule** (`PRAGMA query_only`) : l'assistant lit, il ne peut rien changer. Outils proposés :

| Outil | Rôle |
|---|---|
| `argonis_summary` | compteurs, urgences, failles exploitées, machines, cibles, dernière analyse |
| `argonis_findings` | constats triés par priorité ; filtres `priority`, `severity`, `target`, `project`, `query`, `kev`, `fixable`, `dismissed`, `relevance`, `limit` |
| `argonis_target` | une cible, son application Coolify et ses failles |
| `argonis_vuln` | fiche d'une faille (OSV, GHSA ou CVE) et cibles touchées |
| `argonis_remediation` | pour un constat (cible + faille) : étape du cycle de vie et options de remédiation, la plus adaptée marquée |

Le plus sûr est une **clé SSH dédiée qui ne peut lancer que cette commande**. Sur le principal, dans `~/.ssh/authorized_keys` de votre utilisateur (qui doit pouvoir faire `sudo -u argonis`) :

```
command="sudo -n -u argonis /usr/local/bin/argonis mcp",restrict ssh-ed25519 AAAA… argonis-mcp
```

avec dans `/etc/sudoers.d/argonis-mcp` : `votre-utilisateur ALL=(argonis) NOPASSWD: /usr/local/bin/argonis mcp`. Puis, sur votre poste, dans la configuration MCP de votre client (Claude Desktop, Claude Code…) :

```json
{
  "mcpServers": {
    "argonis": {
      "command": "ssh",
      "args": ["-i", "~/.ssh/argonis-mcp", "-T", "votre-utilisateur@vps1", "argonis-mcp"]
    }
  }
}
```

Le dernier argument est ignoré : la clé impose la commande. Exemples de questions : « Qu'est-ce que je dois corriger en premier cette semaine ? », « Quelles applications Coolify sont touchées par CVE-2026-… ? ».

## Lire les résultats

- Une faille est comptée une fois par cible, même si plusieurs paquets la portent.
- **Corrigé en** donne la plus petite version corrigée au-dessus de celle installée. « pas encore » : aucun correctif publié, ou la base ne le précise pas.
- Pour les paquets Debian et Ubuntu, le nom affiché est le **paquet source** (par exemple `openssl` pour `libssl3`), car c'est ainsi qu'OSV les référence. La correction passe en général par une nouvelle image de base ou un `apt upgrade`.
- « exposée » signale une cible joignable de l'extérieur : un port publié sur une autre adresse que `127.0.0.1`, ou un domaine déclaré dans Coolify (applications servies par son proxy).
- Ne rien trouver ne prouve pas qu'on est à l'abri : OSV ne couvre que les failles publiées, et certains binaires copiés à la main échappent à l'inventaire.

## Développement

```sh
make test    # tests unitaires et d'intégration (SCALIBR réel sur une image générée)
make vet
```

La CI (`.github/workflows/ci.yml`) lance gofmt, vet, les tests et les builds amd64/arm64 à chaque push et pull request.

### Publier une version

```sh
git tag v0.2.0 && git push origin v0.2.0
```

Le workflow `release.yml` teste, compile les binaires statiques amd64 et arm64, les archive avec `deploy/`, calcule `SHA256SUMS` et crée la release GitHub. `install.sh` prend ensuite cette version automatiquement.

Structure :

```
cmd/argonis/          point d'entrée et sous-commandes
internal/inventory/   OSV-SCALIBR : hôte et images
internal/docker/      client Docker officiel (moby)
internal/coolify/     API Coolify et rattachement des conteneurs
internal/osv/         API OSV, sévérité, versions corrigées
internal/store/       SQLite
internal/report/      format de l'inventaire d'une machine
internal/ingest/      enregistrement d'un inventaire et rattachement à Coolify
internal/link/        lien secondaire → principal (TLS épinglé, signatures)
internal/secondary/   mode secondaire
internal/remote/      API de l'application desktop (appairage, défi age, lecture)
internal/collector/   orchestration et planification
internal/web/         dashboard (gabarits, htmx embarqué)
deploy/systemd/       unités systemd et .env par défaut (embarqués dans le binaire)
deploy/install.sh     installation depuis l'archive de release
deploy/{helm,flux,terraform,ansible}/   autres modes de déploiement
desktop/              application de bureau (workspace Rust)
docs/                 API, bible de design, notes de conception, captures
install.sh            installation en une ligne (URL publiée : reste à la racine)
```


## Kubernetes (k3s), Flux, Terraform, Ansible

Argonis s'installe aussi dans un cluster, et se met à jour comme le reste de votre infrastructure.

| Outil | Fichiers | Rôle |
|---|---|---|
| **Helm** | `deploy/helm/argonis` | le chart (publié sur `oci://ghcr.io/lightinn/charts`) |
| **Flux** | `deploy/flux` | `HelmRepository` + `HelmRelease` : Flux suit les nouvelles versions du chart (`version: "0.x"`) |
| **Terraform** | `deploy/terraform` | module : espace de noms, mot de passe, `helm_release` |
| **Ansible** | `deploy/ansible` | rôle : Argonis en secondaire sur chaque nœud (paquets du système), ou en principal |

Dans le cluster, Argonis lit les pods par l'API Kubernetes (des listes seulement : pods, services, Ingress, et Deployments, StatefulSets et DaemonSets pour leurs labels), télécharge chaque image depuis son registre pour l'inventorier, et regroupe les réplicas par charge de travail (`espace/déploiement`). Il détecte l'exposition (Services `LoadBalancer` et `NodePort`, et les services publiés par un Ingress). Il ne monte ni le socket du moteur de conteneurs, ni le système de fichiers du nœud : le pod est non privilégié, sans capacité, en lecture seule. Les images de registres privés demandent de nommer leurs secrets de registre dans `rbac.pullSecrets`. La mise à jour par le dashboard est masquée : c'est Flux ou Helm qui change la version.

```sh
helm install argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --create-namespace \
  --set clusterName=prod --set ownImages='ghcr.io/moi/*'
```

**Première installation, par exemple trois nœuds k3s :**

- **Une seule release par cluster**, dans l'espace de noms `argonis` : elle lit les pods de tous les nœuds. Le pod est unique (`replicas: 1`, mise à jour `Recreate`) car la base SQLite n'a qu'un écrivain ; une seconde release ferait un second collecteur avec sa propre base.
- **Le nom du cluster** (`clusterName`) nomme aussi les cibles : choisissez-le avant la première analyse, un par cluster.
- **La base** est sur un volume de 2 Go. Sous k3s, la classe par défaut (`local-path`) écrit sur le disque d'un nœud et y attache le pod : si ce nœud disparaît, le suivi et l'historique aussi (une analyse refait l'inventaire). Une classe répliquée (Longhorn…) l'évite ; pas de NFS, où SQLite verrouille mal.
- **Les droits** : un `ClusterRole` en lecture seule, sans `get` ni secrets. Pour les images de registres privés, `rbac.pullSecrets` (`[boutique/harbor-robot]`) ajoute un `Role` par espace de noms, limité aux secrets nommés. `rbac.readPullSecrets: true` fait la même chose sans liste, mais ce droit porte sur tous les secrets du cluster, et la liste des pods en donne les noms : à éviter. Argonis installé sur les nœuds k3s ou RKE2 lit plutôt `registries.yaml`, sans aucun de ces droits.
- **Les paquets des nœuds eux-mêmes** (système, services de l'hôte) ne se voient pas depuis un pod : installez Argonis en secondaire sur chaque nœud (`deploy/ansible`) et ouvrez-lui la réception, `--set secondaries.enabled=true --set secondaries.publicURL=https://<ClusterIP du service>:8485` (les NOTES du chart donnent la commande qui lit cette adresse, joignable depuis chaque nœud). Le jeton se crée dans le dashboard (Machines, « Ajouter une machine »). Sur ces nœuds, le secondaire laisse les pods à la release, sans les compter deux fois, tant qu'elle est dans l'espace de noms `argonis` (sinon : `ARGONIS_CLUSTER_NAMESPACE`). Chaque nœud dit aussi son k3s : version lue dans le binaire (sans l'exécuter), fin de support de sa branche de Kubernetes, failles publiées au NIST ; sa mise à jour est **un geste par cluster**, depuis le nœud le plus en retard, serveurs d'abord puis agents, une branche à la fois. Donnez à ces nœuds le même `ARGONIS_CLUSTER_NAME` que `clusterName` : sinon le cluster prend le nom tiré de son autorité (`k8s-…`), le même sur chaque nœud mais différent de celui du chart.

## K3s : Argonis installé sur un nœud

Installé en service (principal ou secondaire) sur un nœud **k3s**, **RKE2**, **k0s**, **MicroK8s** ou **kubeadm**, Argonis inventorie, en plus du système, les pods qui tournent **sur ce nœud**, sans réglage. Il détecte le kubeconfig de l'administrateur (nœud serveur) ou celui du kubelet (tout nœud) :

| Distribution | Kubeconfig (serveur, puis kubelet) | containerd | `ctr` |
| --- | --- | --- | --- |
| k3s | `/etc/rancher/k3s/k3s.yaml`, `/var/lib/rancher/k3s/agent/kubelet.kubeconfig` | `/run/k3s/containerd/containerd.sock` | `k3s ctr` |
| RKE2 | `/etc/rancher/rke2/rke2.yaml`, `/var/lib/rancher/rke2/agent/kubelet.kubeconfig` | `/run/k3s/containerd/containerd.sock` | `/var/lib/rancher/rke2/bin/ctr` |
| k0s | `/var/lib/k0s/pki/admin.conf`, `/var/lib/k0s/kubelet.conf` | `/run/k0s/containerd.sock` | `k0s ctr` |
| MicroK8s | `/var/snap/microk8s/current/credentials/client.config`, `…/kubelet.config` | `/var/snap/microk8s/common/run/containerd.sock` | `/snap/microk8s/current/bin/ctr` |
| kubeadm | `/etc/kubernetes/admin.conf`, `/etc/kubernetes/kubelet.conf` | `/run/containerd/containerd.sock` | `/usr/bin/ctr` |

Non pris en charge : un kubeconfig qui s'authentifie par un programme externe (`exec`, `auth-provider` : EKS, GKE, AKS), les nœuds sous **CRI-O** (OpenShift, certains kubeadm : pas de `ctr`, les images viennent alors du registre), `crictl` (il ne sait pas exporter une image), Talos (pas de service sur l'hôte), kind et minikube (le nœud est un conteneur : installez Argonis dans le cluster). Essais réels (`docs/conception/essais-kubernetes.md`) : un plan de contrôle k3s, en serveur comme en agent, avec de vraies charges de travail, et l'export d'image par le `ctr` de k3s contre un vrai containerd. Le contrôleur k0s est aussi essayé. Les autres chemins (worker k0s, RKE2, MicroK8s, kubeadm) viennent de leur documentation et sont testés sur des arborescences factices.

- **Chaque nœud rapporte ses propres pods** (filtre `spec.nodeName`, nom lu dans le certificat du kubelet). Avec un Argonis par nœud, aucun pod n'est compté deux fois, les droits du kubelet suffisent sur un agent, et un nœud éteint n'emporte que ses pods. Un déploiement réparti sur trois nœuds est rapporté par chacun des trois, mais Projets et les gestes n'en font qu'une ligne et qu'une cible, avec la liste de ses nœuds (même cluster, espace de noms, charge, conteneur et image) ; une image construite par vous se reconstruit par un seul geste pour tout le cluster. Un Job terminé ne compte plus ; un CronJob garde sa cible entre deux exécutions (état « scheduled »).
- **Les images sont exportées du containerd du nœud** par son `k3s ctr` (`images export`, architecture du nœud) : c'est l'image qui tourne, sans réseau ni identifiants de registre, y compris une image importée à la main. Si l'export échoue, Argonis la télécharge depuis son registre, comme dans le cluster.
- Projet, charge de travail, exposition (Services `LoadBalancer` et `NodePort`, et Ingress) et origine sont lus comme dans le cluster. Docker peut tourner à côté : ses conteneurs s'ajoutent.
- **Nœud agent :** l'identité du kubelet lit pods et services, mais ni les Ingress ni les charges de travail. Sur un agent, un pod n'a donc pas d'exposition par Ingress, ni le projet ou le gestionnaire (Flux, Argo CD, Helm) posés seulement sur son Deployment ; le journal le rappelle au démarrage.
- **Jamais compté deux fois :** avec k3s lancé en `--docker`, les conteneurs des pods que Docker liste aussi sont gardés côté pod (par identifiant de conteneur, et le label `io.kubernetes.pod.uid` du kubelet pour les conteneurs « pause »). Si Argonis tourne déjà dans le cluster (chart Helm, qui lit tous les nœuds), le nœud lui laisse ses pods et le signale dans ses avertissements : il faut un pod `app.kubernetes.io/name=argonis` lancé avec l'image officielle (`…/lightinn/argonis`, miroir compris) en mode cluster (`ARGONIS_KUBERNETES=true`) et, quand le nœud peut lire les liaisons RBAC (nœud serveur), un compte de service lié à un rôle de cluster. Un agent ne lit pas ces liaisons : il exige alors que ce pod soit dans l'espace de noms de la release (`argonis` par défaut, sinon `ARGONIS_CLUSTER_NAMESPACE`), pour qu'un locataire ne puisse pas faire taire les agents depuis son propre espace. Sur un hôte Incus, le principal laisse le k3s d'une instance à son propre secondaire (`/etc/argonis/secondary.env`, sauf `ARGONIS_K3S=false`) tant que ce secondaire envoie : silencieux depuis plus de trois intervalles (trois heures au moins), arrêté ou désappairé, le principal relit les pods lui-même et le signale.
- **Plusieurs clusters :** chaque pod porte le nom de son cluster (`ARGONIS_CLUSTER_NAME`, sinon une identité tirée de son autorité de certification, `k8s-1a2b3c4d` : la même sur chaque nœud, stable quand on ajoute ou retire des serveurs ; réglez le nom pour l'afficher lisiblement). Dès que deux clusters sont connus, le projet d'un pod en est suivi (« boutique (prod-eu) ») : deux clusters aux mêmes espaces de noms ne se mélangent ni dans les projets ni dans les gestes. L'API donne `cluster` sur les cibles, les constats et les cibles des gestes.
- Si l'API du cluster ne répond pas, la liste des conteneurs de la machine, Docker compris, est gardée telle quelle jusqu'à son retour, avec un avertissement.

`ARGONIS_K3S=false` coupe la détection, `true` l'exige (erreur au démarrage si le nœud est illisible) et rapporte les pods même si Argonis tourne aussi dans le cluster. `ARGONIS_KUBE_IGNORE_NAMESPACES` vaut aussi ici. Un nœud sans Argonis n'est pas couvert : installez un secondaire sur chacun (`deploy/ansible` le fait).

## Ce que vous développez, et ce que vous utilisez

Un conteneur n'a pas le même sens selon que vous en écrivez le code ou que vous déployez le logiciel de quelqu'un d'autre. Chaque cible a donc une **origine** :

- **développé par vous** : l'hôte, les applications Coolify construites depuis un dépôt git, les images qui correspondent à `ARGONIS_OWN_IMAGES` (ex. `ghcr.io/moi/*`), les pods annotés `argonis.io/own: "true"`, et les images d'un **registre privé** (Harbor, registre local, Artifact Registry…) sauf ses projets de cache (`dockerhub`, `proxy`, `*-proxy`, `*-cache`, `mirror`…), qui servent les images d'éditeurs. Vos dépendances sont les vôtres : toute faille pertinente est une action possible.
- **utilisé tel quel** : tout le reste (Meilisearch, Postgres, Traefik…). Vous ne corrigerez pas à la main les sous-dépendances d'une image d'éditeur : vous attendrez sa prochaine version. Ses failles ne sont donc rangées en « bruit » (avec la raison, rien n'est supprimé) que si elles ne sont ni **exploitées en vrai** (catalogue KEV) ni **très probablement exploitables** (EPSS ≥ 10 %). Ce qui reste en avant pour ces cibles, c'est la nouvelle version à installer (voir ci-dessous).

Un registre privé range parfois **vos** images dans un projet que cette règle prend pour un cache (le projet `library` de Harbor, par exemple). Le réglage **Images développées par vous** (`origin.own_images`, Paramètres › Analyses, un motif par ligne, ex. `harbor.exemple.fr/library/*`) ajoute ces images aux vôtres ; il s'ajoute à `ARGONIS_OWN_IMAGES`. Il vaut pour le collecteur principal et ses instances Incus ; une machine secondaire (`argonis secondary`) calcule l'origine avec sa propre configuration. Les conteneurs déjà enregistrés changent au prochain inventaire complet.

La détection se corrige à la main sur la page de chaque cible (Origine : automatique, développé par vous, utilisé tel quel).

## Suivre les nouvelles versions (à la Renovate)

Argonis repère les composants versionnés que vous déployez et dit ce qui a changé. Page **Versions** du dashboard, ou en ligne de commande :

```sh
argonis bump check ~/gitops --notes          # liste les mises à jour, avec les notes de version
argonis bump apply ~/gitops --pr             # applique patch/minor et ouvre la demande de fusion GitHub
argonis bump apply ~/gitops --types major    # les sauts majeurs, quand vous êtes prêt
```

Repéré dans vos dépôts : images (manifestes Kubernetes, Kustomize `images:`, Dockerfile, docker-compose, Flux `OCIRepository`), **charts Flux `HelmRelease`**, **providers et modules Terraform/OpenTofu**, **collections et rôles Ansible**, **actions GitHub**. Sont aussi vérifiées les images des conteneurs en cours d'exécution : un tag flottant (`latest`) est signalé, avec la dernière version à épingler.

Les versions fixes sont réécrites ligne à ligne (une ligne modifiée entre-temps n'est jamais devinée) ; les plages et les références par condensat sont laissées telles quelles. La demande de fusion reprend les notes de version GitHub publiées entre votre version et la nouvelle. Flux, `terraform apply` ou `ansible-playbook` appliquent ensuite la fusion : c'est ce qui rend les mises à jour automatiques sans que l'outil ait la main sur le cluster.

**Registres privés (Harbor…)** : pour lire les tags, le collecteur utilise, dans l'ordre, les identifiants de k3s ou RKE2 (`/etc/rancher/k3s/registries.yaml`, section `configs`), ceux des `imagePullSecrets` des pods (nommés dans `rbac.pullSecrets`), puis `~/.docker/config.json` de root (ou `DOCKER_CONFIG`). Un compte robot Harbor en lecture suffit. Les identifiants restent en mémoire du collecteur, jamais en base.

Le **même trousseau sert au téléchargement des images à inventorier** : `imagePullSecrets` du pod, identifiants vus sur d'autres pods, `registries.yaml` de k3s ou RKE2, puis `~/.docker/config.json`. Avec k3s, les nœuds tirent leurs images avec `registries.yaml` et les pods n'ont aucun `imagePullSecrets` : c'est ce fichier qu'Argonis lit. Sur un hôte Incus, le collecteur le lit **dans la VM** (par l'API Incus, comme le kubeconfig) ; installé sur le nœud lui-même, il lit le fichier local. Aucun secret à recopier. Deux messages à connaître : « refus d'accès de <registre> » (aucun des identifiants ci-dessus n'est accepté : créez un compte robot en pull sur le projet), et « image absente du registre » (le condensat exécuté n'existe plus et le tag non plus : image retirée, nettoyée par le registre ou chargée à la main). Quand seul le condensat a disparu, Argonis analyse le tag actuel, qui peut différer de l'image exécutée (une ligne d'avertissement dans le journal). Une API Kubernetes lente (VM chargée) est interrogée par pages de 100 pods, avec un réessai sur délai dépassé.

Pour que le collecteur surveille vos dépôts en continu : `ARGONIS_BUMP_REPOS="gitops=https://github.com/moi/gitops.git@main"` (ou un chemin local), `ARGONIS_BUMP_INTERVAL=24h` (`off` pour désactiver) et, pour un dépôt privé, `ARGONIS_GITHUB_TOKEN`.

### Connecter vos dépôts (et les PR de Renovate)

Argonis ne devine pas vos dépôts : on les lui donne, depuis **Paramètres → Connecteurs**, l'application desktop ou l'assistant MCP (`argonis_settings` pour lire, `argonis_settings_update` pour écrire) : ce sont des réglages comme les autres, appliqués sans redémarrage.

| Réglage | Rôle |
| --- | --- |
| `connectors.github_token` | jeton GitHub **en lecture seule** (droits *Contents* et *Pull requests* en lecture, *Commit statuses* en lecture facultatif pour l'état du CI) : cloner, lister les PR. Secret : jamais affiché, ni dans le HTML, ni dans l'API, ni dans les journaux. |
| `connectors.forge`, `connectors.forge_url`, `connectors.forge_token` | une forge en plus de GitHub : `gitlab` (gitlab.com ou auto-hébergé) ou `forgejo` (Forgejo, Gitea, Codeberg), son adresse en https (`https://gitlab.com` ; http seulement pour une forge sur la machine même, le jeton ne partant jamais en clair) et un jeton **en lecture** (GitLab : *read_api* et *read_repository* ; Forgejo : *repository* et *user* en lecture). Ses dépôts sont listés, clonés et testés comme ceux de GitHub, sans le suivi des PR de Renovate. Secret, comme le jeton GitHub. |
| `connectors.proxmox_token` | jeton d'API d'un nœud Proxmox VE (`utilisateur@royaume!nom=secret`, rôle *PVEAuditor*) : inventaire des conteneurs LXC. Secret, comme le jeton GitHub. |
| `connectors.proxmox_ignore` | VM et conteneurs Proxmox à laisser de côté, par numéro ou par nom, séparés par des virgules. |
| `connectors.repos` | une ligne par dépôt : `nom=https://github.com/org/depot.git@branche` (ou un chemin local), ou `github:org/*` pour tous les dépôts non archivés d'une organisation. |
| `connectors.repo_map` | rattachement dépôt → cible, quand le chemin ne suffit pas : `dépôt:préfixe=motif`, par exemple `fluxcd-calebasse:apps/overlays/prod/=*prod*` (le motif se lit sur l'identifiant, le nom ou le nœud de la cible). |
| `connectors.pr_interval` | fréquence de lecture des PR (1 h par défaut, 5 min au plus court, `off`). |

**Un dépôt privé, sans lire de documentation.** L'onglet donne, pour GitHub comme pour GitLab ou Forgejo, les droits minimaux du jeton et un bouton qui ouvre sa page de création (pré-remplie avec le nom et les droits sur GitHub et GitLab). Dès que le jeton est collé, Argonis lit les dépôts qu'il voit et les propose en cases à cocher ; une erreur dit quoi corriger : jeton refusé ou expiré (avec le lien pour en recréer un), droit manquant (lequel), dépôt introuvable, forge injoignable.

**« Tester le connecteur »** (Paramètres, ou `POST /api/v1/settings/test-connector`) dit, dépôt par dépôt, s'il est lisible avec ce jeton et combien de PR de Renovate sont vues ; une erreur dit pourquoi (« dépôt introuvable ou jeton sans accès »).

**Ce que ça change dans le plan d'action** : au lieu d'un `kubectl rollout restart` ou d'une commande à la main, l'action dit *« Fusionner la PR #457 : infisical/infisical v0.167.23 → v0.167.28 (`flux/tooling/apps/infisical/helmrelease.yaml` ligne 19) »*. Le tag d'une image écrit dans les `values` d'un HelmRelease est lu comme celui d'un manifeste ; la cible est reconnue par ses labels Flux/Helm lus sur le Deployment (pas seulement le pod). Une PR en brouillon, en conflit ou dont la CI échoue est signalée ; si une version plus récente existe que celle de la PR, aussi ; une PR fusionnée reste 48 h comme *« fusionnée, en attente du déploiement par Flux »*. Sans PR, l'action propose toujours `argonis bump apply <dépôt> --pr`. Sans aucun dépôt connecté, elle dit « aucun dépôt connecté ».

**Rattachement** : une déclaration est rattachée à une cible, dans l'ordre, par le nom et l'espace de noms de la release Flux, par vos règles `repo_map`, puis par le nom du cluster dans le chemin du fichier (`infra.tooling.vm` → `flux/tooling/…`). S'il en reste plusieurs, toutes sont montrées et l'action le dit : mieux vaut deux lignes que la mauvaise.

Exemple pour une infrastructure `infra` (OpenTofu, Ansible, Flux) et une application `calebasse` déployée par `fluxcd-calebasse` :

```
connectors.repos:
  infra=https://github.com/rhyzom-io/infra.git@main
  calebasse=https://github.com/rhyzom-io/calebasse.git@main
  fluxcd-calebasse=https://github.com/rhyzom-io/fluxcd-calebasse.git@main
connectors.repo_map:
  fluxcd-calebasse:apps/overlays/prod/=*prod*
```

Limites : GitHub seulement pour les PR (les autres dépôts sont clonés sans suivi des PR) ; un seul jeton de lecture pour tous les dépôts ; `argonis bump apply --pr` écrit avec `ARGONIS_GITHUB_TOKEN` (jeton distinct, avec droit d'écriture).

## Détecter une intrusion

Rien d'autre ne cherche un attaquant **déjà présent** : Argonis lit les failles, pas les traces. Une fois par jour (à 03:00 par défaut), le collecteur lit chaque machine, l'hôte et ses instances Incus démarrées, et y cherche des signes d'intrusion. L'onglet **Intrusions** du dashboard, l'application desktop (`GET /api/v1/intrusion`) et l'outil MCP `argonis_intrusion` montrent le résultat.

**Ce qui est regardé** (des fichiers connus, jamais un parcours des disques) :

| Contrôle | Règle absolue (toujours anormal) | Suivi des changements |
| --- | --- | --- |
| comptes | un second compte root (UID 0), un compte sans mot de passe, un compte de service avec un mot de passe ou un shell de connexion (gravité moyenne pour `postgres`, `git`… qui en ont un par conception) | liste des comptes et des groupes |
| `/etc/ld.so.preload` | non vide (technique de rootkit) | |
| clés SSH | une clé autorisée pour un compte de service | empreintes des clés de chaque `authorized_keys`, commande forcée signalée |
| tâches planifiées, unités systemd | une commande dont le **programme lancé** est dans `/tmp`, `/var/tmp`, `/dev/shm` ou un dossier caché (pas ses arguments : `find /tmp -delete` est sans suite) | cron, `cron.d`, `cron.*`, unités et minuteurs |
| démarrage et accès | | `rc.local`, `sshd_config`, `pam.d`, `profile.d`, `ld.so.conf*`, `sudoers`, `sudoers.d` |
| ports | | ports TCP et UDP en écoute (`/proc/net`), sauf les ports éphémères (≥ 32768) de la boucle locale et de l'UDP, qui changent chaque jour |
| connexions SSH | une connexion de root par mot de passe | qui se connecte, et d'où (fin de `auth.log`, sinon journal de systemd, aussi dans les conteneurs et les VM Incus) |

**Le premier passage dresse l'état de la machine**, il ne juge pas. Ce qu'il a trouvé s'affiche comme *référence à valider* : relisez-le, puis validez : la validation ne vaut que pour la liste que vous avez vue, un élément arrivé entre-temps la refuse (409) et se relit. Après, tout écart (nouveau compte, nouvelle clé, nouveau port, fichier modifié, élément disparu) devient un signal ; vous le classez *en cours*, *risque accepté* (il entre alors dans la référence) ou *faux positif*. **Tant que la référence n'est pas validée, seules les règles absolues alertent** : un implant déjà présent le premier jour ne passe donc pas inaperçu. Les alertes ont le format `ARGONIS [!] #INTRUSION - machine`, puis le changement le plus grave, combien d'autres et quoi faire si ce n'est pas vous (« Pas vous : retirez sa ligne de /root/.ssh/authorized_keys ») ; seuil réglable (`intrusion.alert_min`). Un écart est de gravité haute, donc alerte au seuil par défaut, quand il ouvre un accès : clé SSH, compte de connexion, membre d'un groupe d'administration (sudo, docker, lxd…), sudoers, fichier de démarrage, tâche planifiée ou unité systemd hors paquet, port joignable depuis le réseau. Les autres écarts restent au dashboard et dans le rapport de la semaine. Une mise à jour de paquets ordinaire ne produit ni signal ni alerte : un fichier qui redevient exactement celui de son paquet suit la référence. La mise en route sur plusieurs machines, et le premier contrôle après une mise à jour d'Argonis, n'envoient qu'un message pour tout le parc.

**Un contrôle qui n'a pas pu lire ses fichiers n'est jamais « propre »** : il est signalé *impossible* avec son motif (machine arrêtée, journal d'authentification absent ou trop gros, droits). Une instance arrêtée est enregistrée *impossible* (« machine arrêtée »), jamais laissée sur un ancien « rien à signaler » ; la page ne montre pas « propre » un passage de plus de 36 h. Un passage qui dépasse son temps est marqué *incomplet* : le budget borne aussi une lecture qui ne reviendrait pas, et les contrôles non faits sont refaits au passage suivant. Un dossier suivi de plus de 2000 entrées est refusé (contrôle impossible) plutôt que lu pendant des heures.

**Il ne gêne pas les applications.** Le contrôle est lent à dessein : une machine à la fois, un fichier à la fois, au plus 50 fichiers et 5 Mio par seconde, 1 Mio par fichier, fin des journaux seulement, priorité CPU minimale du fil sous Linux, 10 minutes au plus par machine, heure creuse. Un fichier dont la taille et la date n'ont pas changé n'est pas relu. Chaque passage note ce qu'il a coûté (durée, fichiers, octets, CPU), affiché dans l'onglet. `intrusion.interval` à `off` le coupe.

### Ce que ce contrôle ne voit pas

- Il lit des fichiers : un attaquant qui a pris **root** sur une machine peut les falsifier. Il peut aussi remettre à l'identique la taille et la date d'un fichier modifié, et ce fichier ne sera alors pas relu. Un contrôle fait depuis l'hôte n'est pas une preuve contre un attaquant qui contrôle l'hôte.
- Un **rootkit dans le noyau** peut cacher un fichier, un compte ou un port au contrôle, qui lit les fichiers tels que le noyau les montre. « D'origine » repose sur la base des paquets, qu'un attaquant root peut aussi réécrire.
- Ce qui ne vit qu'**en mémoire** (programme lancé puis effacé, code injecté dans un processus) ne laisse rien dans les fichiers relus.
- Il ne vérifie pas encore l'intégrité des programmes (`dpkg --verify`), les processus en cours, les fichiers SUID ni les modules du noyau : c'est l'étape suivante, plus coûteuse, qui devra être répartie sur plusieurs jours.
- Il ne regarde pas à l'intérieur des conteneurs ni des pods (seuls les ports qu'ils publient sur l'hôte sont vus) : pour cela, Falco et CrowdSec, quand ils tournent déjà dans vos clusters.
- Il ne bloque rien et ne nettoie rien : il alerte, la réponse est à vous.
- Dans un cluster Kubernetes, le collecteur ne contrôle pas son propre conteneur ; il contrôle les instances Incus qu'il peut lire.

## Performances

**Collecteur.** Le téléchargement des fiches de failles se fait en parallèle (16 requêtes à la fois, `Workers` du collecteur) : une base vide se remplit en quelques minutes au lieu de plus d'une heure. Les fiches arrivent une à une dans la base : une analyse interrompue reprend où elle s'était arrêtée, et une fiche qui échoue n'empêche plus ni les autres ni les étapes suivantes (KEV, EPSS, alertes) : elle est signalée en avertissement et retentée au passage suivant.

**Dashboard.** Les failles ne sont plus recalculées en SQL à chaque page. Le processus web garde en mémoire un **instantané** de tous les constats (priorité, pertinence et impact calculés une fois par faille), reconstruit seulement quand les données changent : des déclencheurs SQLite incrémentent un compteur de génération à chaque écriture du collecteur, relu au plus toutes les 250 ms. Pendant la reconstruction (environ 0,2 s sur une grosse base) l'ancien instantané continue de servir. Chaque page rendue est gardée (clé : version de l'instantané + adresse), compressée une fois et servie avec un `ETag` (réponse 304 si le navigateur l'a déjà). Les listes sont paginées par 50 lignes (« Afficher les suivantes ») et le formulaire de suivi n'est chargé qu'à l'affichage de sa ligne.

Mesures sur une base réaliste (`go test ./internal/web -bench Pages` : 6 machines, 150 cibles, 45 images, 4 000 failles connues) :

| Page | Avant | Premier rendu | Depuis le cache |
|---|---|---|---|
| Vue d'ensemble | 2 730 ms | ~7 ms | ~0,2 ms (état des machines relu à chaque fois) |
| Failles | 2 510 ms | ~4,5 ms | ~20 µs |
| Failles, tout afficher | 1 163 ms | ~4,4 ms | ~20 µs |
| Recherche | 971 ms | ~3,7 ms | ~20 µs |
| Cible | 549 ms | ~3,5 ms | ~18 µs |
| Après une écriture du collecteur | ~7,7 s | ~0,2 s (en tâche de fond) | — |

Côté serveur, une page déjà vue est servie 10 000 à 120 000 fois plus vite, et une page jamais vue 150 à 550 fois plus vite. Viser ×1 000 dès le premier rendu voudrait dire 2,5 ms : c'est déjà à peu près le temps d'écrire 50 lignes de HTML et de les compresser. Et dans le navigateur, ×1 000 sur 2,5 s ferait 2,5 ms de bout en bout, sous la durée d'une seule image affichée (~16 ms) : le temps ressenti est désormais celui du réseau et de l'affichage. Ce qui restait à gagner l'a été : navigation sans rechargement (`hx-boost`), réponses gzip, 304.

## Hôte Incus (VM et k3s dans les VM)

Sur un hôte Incus, le collecteur détecte le socket (`/var/lib/incus/unix.socket`, ou `ARGONIS_INCUS_SOCKET`) et inventorie chaque instance **démarrée**, de **tous les projets Incus**, comme une machine à part (`hôte.instance`, ou `hôte.projet.instance` hors du projet `default`) :

- les **paquets du système** de la VM ou du conteneur, lus dans l'instance par l'API Incus (bases dpkg, apk, rpm : rien n'est exécuté ni installé dedans ; l'agent Incus doit tourner dans les VM) ;
- si l'instance porte un **cluster k3s** (`/etc/rancher/k3s/k3s.yaml` présent), les images exécutées par ses pods. Les pods sont regroupés par **projet** (`app.kubernetes.io/part-of`, Argo CD, Flux, Helm, sinon l'espace de noms) ; les espaces de noms système (`kube-system`…) vont dans « Plateforme Kubernetes ». Le collecteur joint l'API du cluster à l'adresse IP de la VM (port 6443) avec le certificat du kubeconfig.

Une instance arrêtée ou supprimée disparaît de la liste au tour suivant (ses failles avec elle). Réglages : `ARGONIS_INCUS=auto|true|false`, `ARGONIS_INCUS_PROJECT` (vide : tous les projets ; un nom : ce projet seulement). Limites : sur le principal seulement ; les conteneurs **Docker** lancés *dans* une VM ne sont pas visibles par l'API Incus : installez un secondaire dans la VM (`argonis secondary --join …`) pour eux.

## Nœud Proxmox VE (conteneurs LXC et VM)

Installé en service systemd sur un nœud Proxmox VE, le collecteur lit la liste des invités **du nœud local** par l'API de Proxmox, en lecture seule. Créez un jeton dédié, sans séparation de privilèges ou avec le rôle *PVEAuditor* sur `/` :

```sh
pveum user add argonis@pve
pveum acl modify / --users argonis@pve --roles PVEAuditor
pveum user token add argonis@pve lecture --privsep 0
```

puis donnez-le au collecteur : réglage « Proxmox : jeton d'API » du dashboard (`connectors.proxmox_token`), ou `ARGONIS_PROXMOX_TOKEN=argonis@pve!lecture=<secret>` dans `/etc/argonis/collector.env`. Le certificat de l'API doit être signé par l'autorité de la grappe (`/etc/pve/pve-root-ca.pem`) ou être exactement celui du nœud (`/etc/pve/local/pveproxy-ssl.pem`, certificat ACME ou importé). Le nœud visé est celui dont le nom est dans `/etc/hostname` (sous `ARGONIS_HOST_ROOT`).

- Chaque **conteneur LXC démarré** devient une machine à part (`nœud.nom`, ou `nœud.ct101` sans nom) : les **paquets de son système** (bases dpkg, apk, rpm) sont lus depuis le nœud dans son système de fichiers (`/proc/<pid>/root`, sinon `/var/lib/lxc/<vmid>/rootfs`), sans rien exécuter dedans. La lecture est confinée à la racine du conteneur : un lien symbolique qui en sort n'est pas suivi, une base de plus de 256 Mio ou qui n'est pas un fichier ordinaire est ignorée. La mise à jour proposée se lance depuis le nœud (`pct exec <vmid> -- …`).
- Une **VM démarrée** ne se lit pas de l'extérieur : un seul avertissement par tour liste celles où installer un secondaire (`argonis secondary join …`). Une VM en sort dès qu'un secondaire portant son nom envoie ses inventaires, ou si elle est exclue (`connectors.proxmox_ignore` : pare-feu, routeur, Windows…).

Un invité arrêté ou supprimé disparaît au tour suivant. `ARGONIS_PROXMOX=false` coupe la source ; `true` signale un nœud introuvable. Non pris en charge : les conteneurs Docker lancés dans un LXC (installez-y un secondaire), les autres nœuds de la grappe (installez Argonis sur chacun), le stockage des invités et les VM arrêtées. Testé sur une API et des systèmes de fichiers factices, pas encore sur un vrai nœud.
