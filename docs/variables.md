# Variables d'environnement

Toute la configuration passe par des variables `ARGONIS_*`, lues dans `/etc/argonis/*.env` :

| Fichier | Lu par | Droits |
| --- | --- | --- |
| `argonis.env` | tous les services de la machine | 0644 |
| `collector.env` | le collecteur (root) : jetons, alertes, connecteurs | 0600 |
| `web.env` | le dashboard : mot de passe, proxys | 0640 root:argonis |
| `secondary.env` | un secondaire : adresse et empreinte du principal | écrit par `argonis secondary join` |

Après une modification à la main : `sudo argonis restart`. La colonne **Réglage** donne le réglage du dashboard qui remplace la variable sans redémarrer ([Réglages](reglages.md)) ; un réglage noté « s'ajoute » se cumule avec la variable au lieu de la remplacer. Un secret se donne aussi par fichier : `ARGONIS_X_FILE=/chemin` à la place de `ARGONIS_X`.

Cette page est vérifiée par un test (`cmd/argonis/docs_test.go`) : chaque variable lue par le code y figure, chaque valeur par défaut écrite dans `internal/config` ou `internal/intel` y est la même, et chaque réglage nommé est bien celui que la variable alimente.

## Base, dashboard et accès

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_DB` | `/var/lib/argonis/argonis.db` | — | base SQLite |
| `ARGONIS_LISTEN` | `127.0.0.1:8484` | — | adresse du dashboard ([Sécurité de l'accès](acces.md)) |
| `ARGONIS_TRUSTED_PROXIES` | vide | — | réseaux des proxys inverses hors de la machine (ex. `172.16.0.0/12` pour Traefik ou Coolify dans Docker) : leur `X-Forwarded-For` est cru et leurs connexions ne sont pas limitées par adresse |
| `ARGONIS_PASSWORD` / `ARGONIS_PASSWORD_FILE` | vide | — | mot de passe HTTP Basic du dashboard (utilisateur `argonis`), tant qu'aucune passkey n'existe pour le domaine déclaré du dashboard |
| `ARGONIS_PASSWORD_FALLBACK` | `false` | — | garde le mot de passe valable en secours une fois une passkey enregistrée pour le domaine du dashboard |
| `ARGONIS_DASHBOARD_URL` | vide | `alerts.dashboard_url` | adresse du dashboard : lien des alertes, domaine des passkeys |
| `ARGONIS_SOBER` | `false` | `display.sober` | mode sobre pour tous : ni paysage, ni animation, ni graphique décoratif |
| `ARGONIS_API_LISTEN` | vide | — | API de l'application desktop, ex. `0.0.0.0:8486` (principal) |
| `ARGONIS_API_URL` | déduite de `ARGONIS_PUBLIC_URL` | — | adresse de l'API mise dans le QR code |
| `ARGONIS_TLS_DIR` | `/var/lib/argonis/tls` | — | certificat du lien et de l'API (principal) |

## Analyses

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_SCAN_INTERVAL` | `1h` | `scan.interval` | inventaire complet (principal) ou envoi (secondaire) |
| `ARGONIS_MATCH_INTERVAL` | `30m` | `scan.match_interval` | correspondance OSV seule |
| `ARGONIS_HOST_ROOT` | `/` | — | racine du système à inventorier |
| `ARGONIS_TMP_DIR` | `/var/lib/argonis/tmp` | — | export temporaire des images (prévoir la taille de la plus grosse image) |
| `ARGONIS_DOCKER` | `auto` (hors d'un pod ; `false` dedans) | — | inventaire des conteneurs Docker : `auto` les lit dès que Docker est là, même installé après Argonis (vérifié toutes les 10 secondes : son arrivée lance une analyse) ; `true` l'exige (son absence est signalée) ; `false` ne le lit jamais, et un Docker présent devient un geste d'entretien « Docker tourne sur … mais n'est pas lu » ; `1`, `0`, `True`… valent `true` ou `false` |
| `ARGONIS_OWN_IMAGES` | vide | `origin.own_images` (s'ajoute) | motifs des images que vous développez, ex. `ghcr.io/moi/*` ([origine](failles.md#ce-que-vous-développez-et-ce-que-vous-utilisez)) |
| `ARGONIS_INTRUSION_INTERVAL` | `24h` | `intrusion.interval` | fréquence du contrôle d'intrusion (au moins `1h`) ; `off` pour le couper |
| `ARGONIS_INTRUSION_HOUR` | `3` | `intrusion.hour` | heure creuse de lancement (0 à 23, heure du serveur) |
| `ARGONIS_DEBUG` | vide | — | journaux détaillés, y compris ceux de SCALIBR |

Sans variable : `host.update_commands`, les commandes de mise à jour de vos machines ([Traiter les failles](failles.md#le-plan-daction)).

## Sources de failles

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_OSV_URL` | `https://api.osv.dev` | `connectors.osv_url` | API OSV |
| `ARGONIS_KEV_URL` | miroir GitHub de la CISA (`https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json`) | `connectors.kev` | catalogue KEV ; `off` pour désactiver |
| `ARGONIS_EPSS_URL` | `https://api.first.org/data/v1/epss` | `connectors.epss` | scores EPSS ; `off` pour désactiver |
| `ARGONIS_NVD_URL` | API CVE 2.0 du NIST (`https://services.nvd.nist.gov/rest/json/cves/2.0`) | `connectors.nvd` | scores CVSS des avis qui n'en ont pas ; `off` pour désactiver |
| `ARGONIS_NVD_KEY` / `ARGONIS_NVD_KEY_FILE` | vide | — | clé d'API NIST facultative (40 CVE par passage au lieu de 5) |
| `ARGONIS_EOL_URL` | `https://endoflife.date/api` | `connectors.eol` | fins de support et dernières versions des services de l'hôte (PostgreSQL, MongoDB…) ; `off` pour désactiver |
| `ARGONIS_DEBIAN_TRACKER_URL` | export JSON du suivi de sécurité de Debian (`https://security-tracker.debian.org/tracker/data/json`) | `connectors.debian` | failles que Debian ne corrigera pas ou reporte (no-dsa, ignored, postponed, fin de suivi), lues une fois par jour et rangées avec la raison de Debian ; `off` pour désactiver |
| `ARGONIS_UBUNTU_TRACKER_URL` | préfixe des fiches par CVE du suivi de sécurité d'Ubuntu (`https://ubuntu.com/security/cves/`) | `connectors.ubuntu` | failles qu'Ubuntu ne corrigera pas ou reporte (ignored, deferred ; la fin de support d'une version ne range rien), lues une CVE à la fois pour les seules failles sans correctif des paquets Ubuntu (200 au plus par analyse, relues chaque semaine) ; `off` pour désactiver |
| `ARGONIS_FEEDS` | vide | `watch.feeds` (s'ajoute) | flux RSS ou Atom de veille, séparés par des espaces |

## Alertes et rapport

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_WEBHOOKS` | vide | `alerts.webhooks` (s'ajoute) | destinations des alertes, séparées par des espaces (`discord:`, `slack:`, `ntfy:`, `json:` facultatifs ; `dossier=nom` après l'adresse) |
| `ARGONIS_NOTIFY_MIN` | `urgent` | `alerts.min` | seuil des alertes : `urgent`, `haute`, `moyenne` |
| `ARGONIS_NOTIFY_PATCH` | `true` | `alerts.patch` | obsolète, sans effet : correctifs et nouvelles versions vont au journal et à la page des mises à jour, jamais en message |
| `ARGONIS_REPORT` | `true` | `alerts.report` | rapport de la semaine, même quand tout va bien |
| `ARGONIS_REPORT_DAY` | `lundi` | `alerts.report_day` | jour du rapport |
| `ARGONIS_REPORT_HOUR` | `9` | `alerts.report_hour` | heure du rapport (heure du serveur) |
| `ARGONIS_REPORT_WEBHOOK` | vide | `alerts.report_webhook` | destination dédiée au rapport (vide : celles des alertes) ; les destinations réservées à un dossier gardent le rapport de leur dossier |
| `ARGONIS_INTRUSION_ALERT_MIN` | `haute` | `intrusion.alert_min` | gravité minimale pour alerter : `critique`, `haute`, `moyenne`. Un message par machine et par contrôle ; un seul pour tout le parc à la mise en route et après une mise à jour d'Argonis |

## Coolify, dépôts et forges

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_COOLIFY_URL` | vide | `connectors.coolify_url` | instance Coolify |
| `ARGONIS_COOLIFY_TOKEN` / `ARGONIS_COOLIFY_TOKEN_FILE` | vide | `connectors.coolify_token` | jeton d'API Coolify (lecture) |
| `ARGONIS_COOLIFY_DEPLOY` | `false` | `connectors.coolify_deploy` | bouton « Redéployer dans Coolify » sur les gestes d'image et de reconstruction ([Installer](installer.md#brancher-coolify-plus-tard)) |
| `ARGONIS_COOLIFY_DEPLOY_TOKEN` / `ARGONIS_COOLIFY_DEPLOY_TOKEN_FILE` | vide | `connectors.coolify_deploy_token` | jeton Coolify distinct, permission « deploy » seule, pour ce bouton ; à mettre dans `collector.env` plutôt qu'en réglage (la base est lisible par le dashboard) |
| `ARGONIS_BUMP_REPOS` | vide | `connectors.repos` | dépôts d'infrastructure à surveiller : `nom=url@branche` ou `nom=/chemin`, séparés par des virgules ([Dépôts et versions](depots.md)) |
| `ARGONIS_BUMP_INTERVAL` | `24h` | — | surveillance des nouvelles versions ; `off` pour désactiver |
| `ARGONIS_BUMP_DIR` | `/var/lib/argonis/repos` | — | où cloner les dépôts |
| `ARGONIS_REPO_MAP` | vide | `connectors.repo_map` | rattachement dépôt → cible : `dépôt:préfixe=motif` |
| `ARGONIS_PR_INTERVAL` | `1h` | `connectors.pr_interval` | lecture des PR de Renovate (5 min au plus court) ; `off` pour désactiver |
| `ARGONIS_GITHUB_READ_TOKEN` | vide | `connectors.github_token` | jeton GitHub en lecture : cloner, lister les PR |
| `ARGONIS_GITHUB_WRITE_TOKEN` | vide | `connectors.github_write_token` | jeton GitHub en écriture, pour le bouton « Ouvrir la PR » |
| `ARGONIS_OPEN_PR` | `false` | `connectors.open_pr` | ouvrir des PR depuis Argonis |
| `ARGONIS_FORGE` | `aucune` | `connectors.forge` | une forge en plus de GitHub : `gitlab` ou `forgejo` |
| `ARGONIS_FORGE_URL` | vide | `connectors.forge_url` | son adresse, en https |
| `ARGONIS_FORGE_TOKEN` / `ARGONIS_FORGE_TOKEN_FILE` | vide | `connectors.forge_token` | son jeton en lecture |
| `ARGONIS_GITHUB_TOKEN` | vide | — | jeton GitHub de `argonis update` (limite de l'API, fork privé) et de `argonis bump apply --pr` ; à défaut de jeton de lecture, sert aussi à cloner. `GITHUB_TOKEN` est lu en dernier recours |

## Mises à jour d'Argonis

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_AUTO_UPDATE` | `false` | `updates.auto` | installer seul les nouvelles versions officielles |
| `ARGONIS_VERSION_CHECK` | `true` | `updates.check` | lire la dernière version publiée : toutes les heures, une fois par jour là où Argonis ne s'installe pas lui-même ; une fois par jour aussi celles de k3s et de RKE2 quand un cluster en dépend (`update.k3s.io`, `update.rke2.io`) ; rien n'est envoyé ([Mettre à jour](installer.md#mettre-à-jour)) |
| `ARGONIS_SELF_UPDATE` | `true` (hors Kubernetes) | — | `argonis update` et bouton du dashboard ; masqués dans un cluster, où Flux ou Helm change la version |
| `ARGONIS_FOLLOW_PRIMARY` | `true` | — | un secondaire se met à jour quand le principal est plus récent (`false` : désactivé) |
| `ARGONIS_SETTINGS_KEY` | vide | — | clé age qui ouvre les secrets d'une sauvegarde de réglages, sans terminal |

## Plusieurs machines

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_NODE_NAME` | nom d'hôte | — | nom de la machine dans le dashboard |
| `ARGONIS_INGEST_LISTEN` | vide | — | réception des secondaires, ex. `0.0.0.0:8485` (principal) |
| `ARGONIS_PUBLIC_URL` | vide | — | adresse du lien vue des secondaires, reprise dans la commande d'ajout |
| `ARGONIS_PRIMARY_URL`, `ARGONIS_PRIMARY_PIN` | écrits par `secondary join` | — | adresse et empreinte du principal (secondaire) |
| `ARGONIS_JOIN_TOKEN` | vide | — | jeton d'ajout d'un secondaire sans fichier de configuration (chart en `mode=secondaire`) : il donne l'empreinte et l'adresse du principal (`ARGONIS_PRIMARY_URL` la remplace), et enregistre le secondaire au premier démarrage ; ensuite la clé suffit |
| `ARGONIS_NODE_KEY` | `/var/lib/argonis/node.key` | — | clé de la machine (secondaire) |
| `ARGONIS_REMOTE_CONTROL` | `true` | — | pilotage du secondaire depuis le principal (`false` : désactivé) |

## Dossiers et étiquettes

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_FOLDERS` | vide | `fleet.folders` | règles des dossiers, une par ligne : `client-a=project:shop*,node:db1*` ([Dossiers](dossiers.md)) |
| `ARGONIS_LABELS` | vide | `fleet.labels` | règles des étiquettes, même forme : `env:prod=namespace:prod*` |

## Kubernetes, Incus, Proxmox

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_KUBERNETES` | `auto` (détecté dans un pod) | — | inventaire du cluster depuis un pod (chart Helm) |
| `ARGONIS_KUBE_API`, `ARGONIS_KUBE_TOKEN_FILE`, `ARGONIS_KUBE_CA_FILE` | compte de service du pod | — | viser un cluster hors d'un pod : adresse de l'API, jeton et autorité |
| `ARGONIS_KUBE_IGNORE_NAMESPACES` | vide | — | espaces de noms laissés de côté (liste) |
| `ARGONIS_CLUSTER_NAME` | empreinte de l'autorité du cluster (`k8s-1a2b3c4d`) | — | nom du cluster Kubernetes porté par ses pods (chart Helm : `clusterName`) ; avec plusieurs clusters, les projets des pods en sont suivis |
| `ARGONIS_CLUSTER_NAMESPACE` | `argonis` | — | espace de noms de la release Helm d'Argonis : sur un agent k3s, seul un Argonis de cet espace lui fait céder ses pods |
| `ARGONIS_HELM_RELEASE` | tirée du nom du pod | — | dans un pod : la release Helm d'Argonis, pour les commandes `kubectl` et `helm` que donnent le dashboard et la CLI ; posée par le chart (le nom du pod tronque une longue release) |
| `ARGONIS_POD_NAMESPACE` | lu dans le compte de service | — | dans un pod : l'espace de noms d'Argonis, pour les mêmes commandes ; posé par le chart |
| `ARGONIS_K3S` | `auto` | — | pods du nœud Kubernetes de la machine : k3s, RKE2, k0s, MicroK8s, kubeadm (`auto` : kubeconfig détecté, aussi quand le nœud arrive après Argonis, voir [Kubernetes](kubernetes.md#sur-un-nœud--k3s-rke2-k0s-microk8s-kubeadm)) ; `false` sur un nœud dont aucun chart ne lit les pods devient un geste d'entretien |
| `ARGONIS_INCUS` | `auto` | — | inventaire des instances Incus (`auto` : socket détecté, aussi quand Incus arrive après Argonis) ; `false` avec Incus présent devient un geste d'entretien |
| `ARGONIS_INCUS_SOCKET` | `/var/lib/incus/unix.socket` | — | socket de l'API Incus |
| `ARGONIS_INCUS_PROJECT` | vide | — | projet Incus à inventorier ; vide : tous |
| `ARGONIS_PROXMOX` | `auto` | — | conteneurs LXC d'un nœud Proxmox VE (`auto` : `/etc/pve` présent et jeton donné) |
| `ARGONIS_PROXMOX_URL` | `https://127.0.0.1:8006` | — | API du nœud (certificat signé par `/etc/pve/pve-root-ca.pem`, ou exactement `/etc/pve/local/pveproxy-ssl.pem`) |
| `ARGONIS_PROXMOX_TOKEN` / `ARGONIS_PROXMOX_TOKEN_FILE` | vide | `connectors.proxmox_token` | jeton d'API Proxmox en lecture seule (`utilisateur@royaume!nom=secret`) |
| `ARGONIS_PROXMOX_IGNORE` | vide | `connectors.proxmox_ignore` | invités laissés de côté (numéros ou noms) |

## Script d'installation

Lues par `install.sh` seulement, à passer après `sudo` : `curl … | sudo ARGONIS_VERSION=v0.2.0 sh`.

| Variable | Défaut | Réglage | Rôle |
| --- | --- | --- | --- |
| `ARGONIS_VERSION` | `latest` | — | version à installer |
| `ARGONIS_DOWNLOAD_ONLY` | vide | — | `1` : télécharger et vérifier sans installer |
| `ARGONIS_REPO` | `LightInn/argonis` | — | dépôt GitHub des releases (fork) |
| `ARGONIS_API` | `https://api.github.com` | — | API GitHub à interroger |
