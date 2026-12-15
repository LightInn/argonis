# Argonis

Un binaire Go, installé sur chaque machine, qui dit quelles failles touchent les machines et leurs conteneurs, sur quelle application Coolify, et si un correctif existe.

Cette version couvre les étapes 1 et 4 de la feuille de route, plus la partie légère de l'étape 2 :

- **Inventaire** avec [OSV-SCALIBR](https://github.com/google/osv-scalibr) : paquets de l'hôte (dpkg, apk, rpm, pacman) et contenu de chaque image Docker en service (paquets système, lockfiles et dépendances npm, Python, Go, Java…).
- **Correspondance** avec [OSV.dev](https://osv.dev) : failles, sévérité (CVSS, sinon niveau déclaré par la base), CVE liées, plus petite version corrigée.
- **Coolify** : les conteneurs sont rattachés à leur application, service ou base de données, avec le projet, le domaine et le dépôt git, par l'API Coolify.
- **Dashboard** : HTML rendu par le serveur et htmx ; vue d'ensemble par sévérité, liste par cible, recherche, filtre « correctif disponible », fiche de chaque faille, bouton « Analyser maintenant ».
- **Plusieurs machines**, à la manière de K3s : un **principal** (base, correspondance, dashboard) et des **secondaires** qui inventorient leur machine et l'envoient. Idéal pour un cluster Coolify réparti sur plusieurs VPS.
- **SQLite** en Go pur, planification interne, aucune dépendance externe à installer.

Pas encore fait : MCP, KEV et EPSS, alertes par webhook, lockfiles du commit déployé, topologie.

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

Le secondaire **ne reçoit aucun ordre** : il ne fait qu'envoyer. Un principal compromis ne peut donc pas prendre la main sur les autres machines par ce canal.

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

1. Sur le principal, dans `/etc/argonis/argonis.env` :

   ```sh
   ARGONIS_INGEST_LISTEN=0.0.0.0:8485
   ARGONIS_PUBLIC_URL=https://<ip-ou-nom-du-principal>:8485
   ```

   puis `sudo systemctl restart argonis-web`.
2. Dans le dashboard, section **Machines**, cliquez **Ajouter une machine** (ou lancez `sudo argonis token` sur le principal). Une commande prête à coller s'affiche :

   ```sh
   curl -fsSL https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo sh -s -- secondary --join https://vps1:8485 --token argonis1.…
   ```

3. Collez-la sur chaque autre VPS (avec le jeton GitHub tant que le dépôt est privé, voir plus bas). Le secondaire s'enregistre, écrit `/etc/argonis/secondary.env`, démarre `argonis-secondary` et envoie son premier inventaire. Il apparaît dans le dashboard sous une minute.

Le secondaire envoie un inventaire toutes les heures (`ARGONIS_SCAN_INTERVAL`) ; seules les images nouvelles sont analysées et transmises. Une machine muette depuis plus de trois intervalles est signalée **silencieuse** en haut du dashboard. Le bouton « Analyser maintenant » ne relance que le principal, puisque les secondaires ne reçoivent pas d'ordres.

Mise à jour d'un secondaire : `curl … | sudo sh -s -- secondary` (sans `--join`, l'enregistrement est conservé). `argonis node list` affiche la version de chaque machine.

## Application desktop et appairage

L'application desktop (dossier `desktop/`) lit Argonis à distance sans passer par le dashboard web. L'API qu'elle utilise est décrite dans [docs/api.md](docs/api.md).

- **Activer** : `ARGONIS_API_LISTEN=0.0.0.0:8486` dans `/etc/argonis/argonis.env`, puis `sudo systemctl restart argonis-web`. Ce port peut être ouvert plus largement que celui des secondaires, puisque rien n'y est lisible sans appareil confirmé.
- **Appairer** : bouton **Appairer un appareil** dans le dashboard (ou `sudo argonis device pair`, qui affiche le QR code dans le terminal). Scannez le QR code ou collez le lien dans l'application. Il sert une seule fois et expire après 10 min.
- **Confirmer** : l'application et le dashboard affichent le même code à 6 chiffres. S'ils correspondent, cliquez **Confirmer**.
- **Sécurité** : l'appareil génère sa clé age **post-quantique** (ML-KEM-768 + X25519) et n'envoie que la clé publique. Chaque connexion commence par un défi chiffré pour cette clé, et seul l'appareil peut y répondre. La session dure 15 min, et le certificat du serveur est épinglé dans le QR code. L'API est en **lecture seule** et ne renvoie que des synthèses, jamais les inventaires bruts ni les secrets.
- **Révoquer** : bouton **Révoquer** du dashboard, `argonis device revoke <id>`, ou « Oublier ce serveur » dans l'application.

## Installation sur le serveur Coolify

Prérequis : Linux amd64 ou arm64, Docker (déjà là avec Coolify), systemd, `curl`.

```sh
curl -fsSL https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo sh
```

Tant que le dépôt est **privé**, GitHub exige un jeton : créez un [jeton fin](https://github.com/settings/personal-access-tokens/new) limité au dépôt `argonis`, avec la seule permission **Contents : Read-only**, puis :

```sh
TOKEN=github_pat_…
curl -fsSL -H "Authorization: Bearer $TOKEN" \
  https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo GITHUB_TOKEN="$TOKEN" sh
```

Le script prend la dernière release, vérifie sa somme SHA-256, puis crée l'utilisateur `argonis`, installe `/usr/local/bin/argonis`, les fichiers de configuration dans `/etc/argonis/` (sans jamais écraser les vôtres) et active les deux services. **La même commande met à jour** une installation existante. Pour une version précise : `ARGONIS_VERSION=v0.1.0`. Pour seulement télécharger et vérifier : `ARGONIS_DOWNLOAD_ONLY=1`.

Une première analyse démarre aussitôt. Elle prend quelques minutes si beaucoup d'images tournent ; les suivantes ne relisent que les nouvelles images.

### Depuis les sources

Go 1.27 ou plus récent :

```sh
git clone https://github.com/LightInn/argonis.git && cd argonis
make build            # ou make build-arm64
sudo ./deploy/install.sh ./argonis
```

### Brancher Coolify

1. Dans Coolify : **Settings → Advanced**, activez **API Access** si ce n'est pas fait.
2. **Keys & Tokens → API tokens** : créez un jeton avec la permission **read** (rien de plus).
3. Renseignez `/etc/argonis/collector.env` :

   ```sh
   ARGONIS_COOLIFY_URL=http://127.0.0.1:8000
   ARGONIS_COOLIFY_TOKEN=<le jeton>
   ```

   `8000` est le port par défaut de Coolify sur l'hôte ; mettez l'URL publique de votre instance si vous l'avez changé.
4. `sudo systemctl restart argonis-collector`

Sans Coolify, Argonis fonctionne quand même : les conteneurs apparaissent sous leur nom Docker.

### Ouvrir le dashboard

Par défaut il n'écoute que sur `127.0.0.1:8484`. Le plus simple est un tunnel SSH depuis votre poste :

```sh
ssh -L 8484:127.0.0.1:8484 votre-serveur
# puis http://localhost:8484
```

Pour y accéder par un VPN (Tailscale, WireGuard), recommandé par la synthèse, mettez l'adresse VPN du serveur dans `ARGONIS_LISTEN` et un mot de passe dans `/etc/argonis/web.env` (`ARGONIS_PASSWORD`, utilisateur HTTP `argonis`). Le dashboard **refuse de démarrer** sur une adresse non locale sans mot de passe. Ne l'exposez pas directement sur Internet : il liste toutes les faiblesses de la machine.

## Configuration

Toutes les options sont des variables d'environnement, lues depuis `/etc/argonis/*.env`.

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `ARGONIS_DB` | `/var/lib/argonis/argonis.db` | base SQLite |
| `ARGONIS_LISTEN` | `127.0.0.1:8484` | adresse du dashboard |
| `ARGONIS_PASSWORD` / `ARGONIS_PASSWORD_FILE` | vide | mot de passe HTTP Basic du dashboard |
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
| `ARGONIS_DOCKER` | `true` | inventaire des conteneurs |
| `ARGONIS_HOST_ROOT` | `/` | racine du système à inventorier |
| `ARGONIS_TMP_DIR` | `/var/lib/argonis/tmp` | export temporaire des images (prévoir la taille de la plus grosse image) |
| `ARGONIS_OSV_URL` | `https://api.osv.dev` | API OSV |
| `ARGONIS_DEBUG` | vide | journaux détaillés, y compris ceux de SCALIBR |

## Commandes

```sh
# Principal
argonis collect                 # le collecteur (service argonis-collector)
argonis serve                   # dashboard et réception des secondaires (service argonis-web)
argonis scan                    # une analyse complète immédiate, résumé dans le terminal (root)
argonis token [--ttl 1h]        # jeton et commande pour ajouter des machines
argonis node list               # machines, dernier envoi, version
argonis node revoke <nom>       # révoque une machine
argonis device pair             # QR code d'appairage dans le terminal
argonis device list             # appareils appairés
argonis device approve|revoke <id>

# Secondaire
argonis secondary join --join https://vps1:8485 --token argonis1.… [--name vps2]
argonis secondary run           # le service argonis-secondary

argonis version
```

Les commandes `token`, `node` et `device` lisent d'elles-mêmes `/etc/argonis/argonis.env` ; lancez-les avec `sudo`.

Pour tester sans rien installer : `sudo ARGONIS_DB=./argonis.db ARGONIS_TMP_DIR=/tmp ./argonis scan`.

Journaux : `journalctl -u argonis-collector -f`, `journalctl -u argonis-web -f`, et sur un secondaire `journalctl -u argonis-secondary -f`.

Mise à niveau depuis la v0.1 : la base est migrée automatiquement ; l'inventaire repart de zéro à la première analyse (les cibles sont désormais rattachées à une machine).

## Lire les résultats

- Une faille est comptée une fois par cible, même si plusieurs paquets la portent.
- **Corrigé en** donne la plus petite version corrigée au-dessus de celle installée. « pas encore » : aucun correctif publié, ou la base ne le précise pas.
- Pour les paquets Debian et Ubuntu, le nom affiché est le **paquet source** (par exemple `openssl` pour `libssl3`), car c'est ainsi qu'OSV les référence. La correction passe en général par une nouvelle image de base ou un `apt upgrade`.
- « exposé » signale les ports publiés sur l'hôte. Les applications servies par le proxy de Coolify n'en ont pas ; leur exposition sera détectée à l'étape 3.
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
deploy/               services systemd, configuration, script d'installation
```
