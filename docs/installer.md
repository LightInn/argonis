# Installer sur un serveur

Pour un VPS ou un serveur Linux, avec ou sans Coolify. Pour un cluster Kubernetes, voir [Kubernetes et k3s](kubernetes.md).

## Installer

Prérequis : Linux amd64 ou arm64, systemd, `curl`. Docker est lu s'il est là (Coolify l'installe déjà), et aussi s'il arrive après Argonis : l'assistant écrit `ARGONIS_DOCKER=auto`, et l'arrivée de Docker lance une analyse.

```sh
curl -fsSL https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo sh
```

Le script télécharge la dernière release, vérifie sa somme SHA-256 et installe `/usr/local/bin/argonis`. Il lance ensuite l'**assistant** : des questions à choix, aux flèches, sans option à retenir.

![Assistant d'installation](images/assistant.png)

- **Rôle** : principal (première machine : base, dashboard, collecteur) ou secondaire (rejoindre un principal avec un jeton, voir [Plusieurs machines](plusieurs-machines.md)).
- **Nom** de la machine : son nom d'hôte, sans question (demandé seulement s'il ne convient pas).
- **Coolify** : la question n'est posée que s'il tourne sur la machine (un Coolify distant se relie dans le dashboard). Collez un jeton d'API (**Keys & Tokens → API tokens**, permission **read**) ; l'assistant vérifie qu'il est accepté. Si l'API est désactivée : **Settings → Advanced → API Access**.
- **Dashboard** : local par tunnel SSH (recommandé), ou sur le réseau avec un mot de passe généré ou choisi.
- **Alertes** : Discord, Slack, ntfy ou un webhook, essayées aussitôt. Le seuil reste « urgent » ; il se règle dans le dashboard.
- **Autres accès** : non par défaut. Sinon : secondaires, application desktop ou les deux, puis l'adresse de la machine vue des autres (IP détectées proposées).
- **Récapitulatif**, puis installation : utilisateur `argonis`, fichiers `/etc/argonis/*.env` aux bons droits, services systemd. À la fin, l'assistant affiche la commande du tunnel SSH et, si besoin, le jeton pour ajouter une machine.

Une première analyse démarre aussitôt. Elle prend quelques minutes si beaucoup d'images tournent ; les suivantes ne relisent que les nouvelles images.

**La suite se fait dans le dashboard**, sans retour au terminal. Sur une installation neuve, l'Aperçu propose dans l'ordre, une étape à la fois, ce qui manque encore : une destination d'alerte, l'adresse du dashboard, vos dépôts, le contrôle d'intrusion. Chaque étape se fait sur la carte ou sur un seul onglet. Elle se passe d'un clic (« Plus tard ») et disparaît une fois faite ; la page reste entière autour.

**La même commande reconfigure** : l'assistant propose « Mettre à jour en gardant la configuration » ou « Reconfigurer » (l'ancienne configuration est gardée en `.bak`). Échap quitte sans rien modifier, et `sudo argonis setup --dry-run` pose les questions sans rien toucher.

Une installation plus ancienne a pu écrire `ARGONIS_DOCKER=false` sur une machine encore sans Docker. L'assistant ne change pas cette valeur sans le demander : « Lire les conteneurs Docker ? » est posée en reconfigurant, et aussi en gardant la configuration quand Docker tourne. Sans question (`--yes`), la fin de l'installation le signale avec la ligne à changer, et le dashboard le montre dans À faire (« Docker tourne sur … mais n'est pas lu »). Quand un setup change les sources lues (Docker, Coolify), l'analyse part aussitôt, et l'Aperçu montre son avancement.

Variantes :

| Besoin | Commande |
| --- | --- |
| sans terminal (script, Ansible) : garde la configuration existante, ou installe un principal par défaut (local, sans Coolify) | `curl … \| sudo sh -s -- --yes` |
| une version précise | `curl … \| sudo ARGONIS_VERSION=v0.2.0 sh` |
| seulement télécharger et vérifier | `curl … \| sudo ARGONIS_DOWNLOAD_ONLY=1 sh` |
| un secondaire, sans question | `curl … \| sudo sh -s -- secondaire --token argonis1.…` |

Le dépôt est public : aucun jeton n'est nécessaire. Pour un fork privé, passez `GITHUB_TOKEN` (`… | sudo GITHUB_TOKEN="$TOKEN" sh`) : un jeton fin limité au dépôt, permission **Contents : Read-only**.

### Depuis les sources

Go 1.27 ou plus récent :

```sh
git clone https://github.com/LightInn/argonis.git && cd argonis
make build                           # binaire ./argonis ; make build-arm64 donne ./argonis-arm64
sudo ./deploy/install.sh ./argonis   # installe le binaire et lance l'assistant
```

Les options après le binaire sont celles de `argonis setup` (`--yes`, `secondaire --token …`).

### Brancher Coolify plus tard

`sudo argonis setup`, « Reconfigurer », puis « Relier Argonis à Coolify ». À la main : `ARGONIS_COOLIFY_URL` et `ARGONIS_COOLIFY_TOKEN` dans `/etc/argonis/collector.env` (`http://127.0.0.1:8000` est l'adresse par défaut de Coolify sur l'hôte), puis `sudo systemctl restart argonis-collector`. Les deux se règlent aussi dans **Réglages › Connecteurs**.

Sans Coolify, Argonis fonctionne quand même : les conteneurs apparaissent sous leur nom Docker.

**Redéployer depuis Argonis** (désactivé par défaut) : un bouton « Redéployer dans Coolify » sur les gestes d'image et de reconstruction d'une ressource Coolify fait le geste sans ouvrir Coolify ; la reconstruction se fait sans cache. Il faut :

- un second jeton Coolify, avec la seule permission « deploy » : le jeton de lecture ne sert jamais à agir. Mettez-le de préférence dans `/etc/argonis/collector.env` (`ARGONIS_COOLIFY_DEPLOY_TOKEN`), que seul le collecteur lit ; saisi dans Réglages › Connecteurs, il est dans la base, que le dashboard lit aussi ;
- l'interrupteur « Redéployer dans Coolify depuis Argonis » (`ARGONIS_COOLIFY_DEPLOY=true`) ;
- un mot de passe ou une passkey : ni un dashboard ouvert sans connexion ni une session en lecture seule ne voient le bouton.

La confirmation nomme la ressource et prévient qu'une application sans déploiement progressif est coupée le temps du redémarrage. Le collecteur revérifie la demande contre le plan d'action, l'exécute, suit le déploiement jusqu'à sa fin et relance une analyse ; le résultat s'affiche sur le geste. Une demande dont l'issue est inconnue (collecteur arrêté pendant l'envoi) n'est jamais renvoyée. Le journal de Réglages › Connecteurs dit qui a demandé quoi, quand, et ce qu'il en est advenu.

## Ouvrir le dashboard

Par défaut, il n'écoute que sur `127.0.0.1:8484`. Le plus simple est un tunnel SSH depuis votre poste :

```sh
ssh -L 8484:127.0.0.1:8484 votre-serveur
# puis http://localhost:8484
```

Les liens des alertes mènent alors à `http://localhost:8484`, qui ne s'ouvre que sur ce poste : au téléphone, une alerte se lit, son lien non. La mise en route du dashboard le dit à l'étape « adresse » et propose deux choix, « Mettre un domaine » (les marches à suivre de Réglages › Accès) ou « Garder ainsi ».

Pour l'ouvrir derrière un proxy HTTPS ou un VPN, et le protéger par passkey : [Sécurité de l'accès](acces.md).

## Mettre à jour

```sh
sudo argonis update            # installe la dernière release et redémarre les services
argonis update --check         # dit seulement s'il y a une version plus récente
sudo argonis update --version v0.3.0
sudo argonis restart           # redémarre les services Argonis de cette machine
sudo argonis status            # une ligne par service : en marche, version, dernière analyse, base
```

`argonis update` télécharge la release GitHub et vérifie sa somme SHA-256. Il contrôle que le nouveau binaire démarre et le remplace atomiquement. Il relance ensuite l'assistant en mode `--yes` : configuration conservée, unités systemd réécrites, services redémarrés. Il marche aussi sur les secondaires. Si le binaire est déjà à jour mais qu'un service tourne encore sur l'ancien (redémarrage raté), il le redémarre ; `--force` réinstalle même à jour.

`argonis status` ne modifie rien et répond même base occupée : le collecteur publie un signe de vie chaque minute, le dashboard répond à `/healthz` sans lire la base. Code 1 si un service ne répond pas.

Depuis le dashboard :

- Toutes les heures, il vérifie s'il existe une version plus récente et affiche alors un bandeau **Mettre à jour**. Le clic dépose une demande que le collecteur (root) exécute dans une unité systemd temporaire (`journalctl -u argonis-update`).
- Le bouton **Redémarrer** de l'onglet Version d'Argonis des réglages fait comme `sudo argonis restart`, mené par le collecteur dans une unité temporaire (`journalctl -u argonis-restart`).
- Avec **Installer automatiquement les nouvelles versions** (`ARGONIS_AUTO_UPDATE=true`), le collecteur installe de lui-même la dernière release officielle, une seule tentative par version.

**Plusieurs machines** : le principal annonce sa version aux secondaires à chaque échange, envoi d'inventaire ou relève des tâches (chaque minute). Un secondaire plus ancien lance alors son propre `argonis update`. Ce n'est pas un ordre : il ne télécharge que la dernière release officielle de GitHub, vérifiée par SHA-256, jamais une adresse ou un fichier fourni par le principal. Mettre à jour le principal depuis le dashboard met donc à jour tout le cluster :

- dans la minute pour un secondaire en v0.20.1 ou plus récent, qui suit dès son premier échange avec le principal, même au milieu d'un tour d'inventaire ;
- à la fin de son prochain tour d'inventaire pour un secondaire plus ancien (en v0.20.0 ou avant), soit en moins d'une heure et quelques minutes avec l'intervalle par défaut. Un principal en v0.20.1 ou plus récent ne lui fait plus refaire les images qu'il a déjà envoyées, et ce tour reste court. Avant cela, un principal qui changeait de format d'inventaire (v0.20.0) faisait réanalyser toutes ses images à un secondaire plus ancien, avec son ancien scanner, et le suivi n'arrivait qu'après ce tour, long sur une machine chargée ;
- une fois le secondaire à jour, il relit une fois ces images dans le nouveau format.

Le secondaire attend l'issue de sa mise à jour. Si elle échoue, ou n'installe rien, il retente à l'intervalle suivant et envoie la raison au principal. Celui-ci l'affiche à côté de sa version en retard, dans le geste « Argonis en retard » et sur la page Intrusions. `ARGONIS_FOLLOW_PRIMARY=false` désactive ce suivi.

**Une machine en retard le dit.** Quand Argonis tourne sur une version plus ancienne que la dernière publiée, un geste d'entretien l'annonce sur l'Aperçu et sur À faire : « Argonis a 5 versions de retard sur srv-a et 4 sur srv-b : une base ou un cache ouverts sur Internet alertent enfin, et plus ». Ses étapes disent ce qu'apporte chaque version manquante (tiré du journal des changements) et la commande, machine par machine : `sudo argonis update`, ou le bouton **Mettre à jour** (du principal dans Réglages › Version d'Argonis, d'un secondaire dans Réglages › Machines). Le rapport de la semaine le dit sur sa ligne des machines. Ce geste n'est jamais urgent et n'envoie pas d'alerte. Il ne dit rien :

- du principal quand la mise à jour automatique est active, que la version est parue depuis moins d'un jour et que son installation n'a pas échoué ;
- d'un secondaire qui rattrape son principal, tant qu'il a eu moins de deux intervalles d'envoi (une heure et demie au moins) pour le faire, sauf s'il dit que sa mise à jour a échoué : le geste donne alors sa raison tout de suite. Passé ce délai, le geste dit qu'il ne suit pas le principal : suivi coupé (`ARGONIS_FOLLOW_PRIMARY=false`), ou sa mise à jour échoue (`journalctl -u argonis-secondary -u argonis-update`).

**La vérification de version.** Le collecteur lit la dernière release officielle sur GitHub, à la même source et avec la même vérification que `argonis update`, sans rien envoyer : toutes les heures quand Argonis peut s'installer lui-même, une fois par jour sinon. Hors ligne, elle échoue sans bruit et réessaie le lendemain. Quand un cluster k3s ou RKE2 donne la version de ses nœuds, il lit aussi, une fois par jour, les versions publiées de la distribution à ses serveurs de canaux (`update.k3s.io`, `update.rke2.io`) : le geste de k3s ne se propose que si une version plus récente existe. Le réglage **Vérifier s'il existe une version plus récente** (`ARGONIS_VERSION_CHECK=false`) coupe les deux : ni bandeau ni geste « Argonis en retard », sauf avec l'installation automatique, qui vérifie toujours ; le geste de k3s d'un cluster sans Argonis sur ses nœuds n'est alors plus évalué.

Là où `argonis update` n'est pas permis (sous Kubernetes, ou `ARGONIS_SELF_UPDATE=false`), Argonis vérifie quand même chaque jour et le geste paraît. Il dit comment monter cette installation : par son chart (`helm upgrade argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --reuse-values`, ou Flux qui suit les versions du chart), ou par l'outil qui l'a déployée.

`ARGONIS_GITHUB_TOKEN` (facultatif, dans `/etc/argonis/collector.env`) relève la limite de l'API GitHub, utile avec beaucoup de machines.

Mise à niveau depuis la v0.1 : la base est migrée automatiquement ; l'inventaire repart de zéro à la première analyse (les cibles sont désormais rattachées à une machine).

## Ce qui tourne sur la machine

Deux processus :

| Service | Utilisateur | Rôle |
| --- | --- | --- |
| `argonis-collector` | root | lit l'hôte et Docker, interroge OSV et Coolify, écrit la base. **N'ouvre aucun port.** |
| `argonis-web` | `argonis` (sans privilèges) | sert le dashboard. Lit la base et ne peut qu'y déposer une demande (analyse, mise à jour…). |

La base `/var/lib/argonis/argonis.db` appartient au groupe `argonis`. Le jeton Coolify n'est lisible que par le collecteur (`/etc/argonis/collector.env`, 0600). Les autres fichiers : `/etc/argonis/argonis.env` (commun) et `/etc/argonis/web.env` (dashboard, 0640). Toutes les variables : [Variables d'environnement](variables.md).

Cycle du collecteur :

- **toutes les heures** (`ARGONIS_SCAN_INTERVAL`) : inventaire de l'hôte, liste des conteneurs, inventaire des images **nouvelles** seulement (une image identifiée par son ID ne change pas), puis correspondance OSV ;
- **toutes les 30 min** (`ARGONIS_MATCH_INTERVAL`) : nouvelle correspondance OSV seule, pour voir les failles publiées depuis. Seules les fiches nouvelles ou modifiées sont retéléchargées ;
- **à la demande**, depuis le bouton du dashboard (prise en compte sous 10 s).

Seuls les noms et versions de paquets sont envoyés à `api.osv.dev`, jamais de chemins ni de noms d'hôte.

## Dépanner

- Journaux : `journalctl -u argonis-collector -f`, `journalctl -u argonis-web -f`, et sur un secondaire `journalctl -u argonis-secondary -f`. `ARGONIS_DEBUG=1` détaille les journaux, SCALIBR compris.
- Tester sans rien installer : `sudo ARGONIS_DB=./argonis.db ARGONIS_TMP_DIR=/tmp ./argonis scan`.
- L'export temporaire des images va dans `ARGONIS_TMP_DIR` (`/var/lib/argonis/tmp`) : prévoyez la taille de la plus grosse image.
- Accès perdu au dashboard, réglages illisibles : [Sécurité d'Argonis](securite.md#si-vous-perdez-laccès).
