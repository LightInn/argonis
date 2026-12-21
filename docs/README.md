# Documentation d'Argonis

Chaque page répond à un besoin. Commencez par le [README](../README.md) : installation et cinq premières minutes.

## Installer

| Je veux… | Page |
| --- | --- |
| installer Argonis sur un serveur (avec ou sans Coolify), le mettre à jour, ouvrir le dashboard | [Installer sur un serveur](installer.md) |
| suivre plusieurs machines depuis un seul dashboard | [Plusieurs machines](plusieurs-machines.md) |
| l'installer dans un cluster (chart Helm, Flux, Terraform, Ansible) ou sur un nœud k3s | [Kubernetes et k3s](kubernetes.md) |
| suivre les VM et conteneurs d'un hôte Incus ou d'un nœud Proxmox VE | [Incus et Proxmox](incus-proxmox.md) |

## Utiliser

| Je veux… | Page |
| --- | --- |
| savoir quoi corriger, suivre une faille, comprendre le bruit masqué | [Traiter les failles](failles.md) |
| recevoir des alertes et le rapport de la semaine, comprendre la priorité | [Alertes et rapport](alertes.md) |
| ranger une flotte par client, projet ou environnement | [Dossiers et étiquettes](dossiers.md) |
| brancher mes dépôts (privés compris), suivre les nouvelles versions, lire un registre privé | [Dépôts et versions](depots.md) |
| savoir si une machine a déjà été compromise | [Détecter une intrusion](intrusions.md) |
| analyser un projet dans ma CI (GitHub, GitLab), exporter les failles | [CI et export](ci.md) |
| poser des questions à un assistant IA | [Assistant IA (MCP)](assistant-ia.md) |

## Régler et sécuriser

| Je veux… | Page |
| --- | --- |
| protéger l'accès au dashboard (passkeys, proxy, VPN), appairer l'application desktop | [Sécurité de l'accès](acces.md) |
| savoir ce qu'Argonis protège et ce qu'il ne protège pas, retrouver l'accès perdu | [Sécurité d'Argonis](securite.md) |
| changer un réglage depuis le dashboard, sauvegarder les réglages | [Réglages](reglages.md) |
| connaître une variable `ARGONIS_*` | [Variables d'environnement](variables.md) |
| retrouver une commande | [Commandes](commandes.md) |

## Pour aller plus loin

- [API de l'application desktop](api.md) : appairage, lecture, réglages
- [Application desktop](../desktop/README.md) et [sa publication](../desktop/docs/RELEASING.md)
- [Performances](performances.md) : ce que coûtent le collecteur et le dashboard
- [Développement](developpement.md) et [publier une version](RELEASING.md)
- [Bible de design Atlas](design/atlas.md) : couleurs, écrans et pré, pour le dashboard comme pour le desktop
- [Notes de conception](conception/) : specs et plans des grandes fonctionnalités
- [CLAUDE.md](../CLAUDE.md) : architecture et conventions, pour qui contribue

## Ce que fait Argonis

| | |
| --- | --- |
| **Inventaire** | [OSV-SCALIBR](https://github.com/google/osv-scalibr) : paquets de l'hôte (dpkg, apk, rpm, pacman), contenu de chaque image (système, lockfiles npm, Python, Go, Java…), pods Kubernetes. |
| **Correspondance** | [OSV.dev](https://osv.dev) : sévérité CVSS, CVE liées, plus petite version corrigée. |
| **Plan d'action** | L'Aperçu et la page À faire disent quoi faire, pas combien de failles il y a : chaque faille corrigeable est rangée sous le geste qui la corrige (mettre à jour une image, reconstruire sur une base à jour, monter une dépendance directe, rafraîchir les dépendances indirectes, recompiler avec un Go plus récent), avec le gain (avant → après), la commande et les liens Coolify et dépôt. |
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
| **Incus et Proxmox** | VM et conteneurs Incus de tous les projets, et les clusters k3s qu'ils portent ; conteneurs LXC d'un nœud Proxmox VE. |
| **Intrusions** | Une fois par jour, chaque machine (l'hôte et ses VM Incus) est lue pour y chercher des signes d'une intrusion déjà en place : compte ou clé SSH ajoutés, tâche planifiée suspecte, port ou connexion inhabituels. Sobre et lent par conception. |
| **Versions** | Surveille les nouvelles versions de vos images, charts et modules (à la Renovate). |
| **Interfaces** | Dashboard web, [application desktop](../desktop/README.md), [API](api.md), serveur MCP pour un assistant IA. |
