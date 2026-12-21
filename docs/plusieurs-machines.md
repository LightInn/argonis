# Plusieurs machines

Un principal et des secondaires, à la manière de K3s : un seul dashboard pour un parc réparti sur plusieurs VPS (cluster Coolify compris).

| Mode | Où | Rôle |
| --- | --- | --- |
| **Principal** | une machine, en général celle où tourne Coolify | base, correspondance OSV, dashboard, réception des secondaires ; il inventorie aussi sa propre machine |
| **Secondaire** | chaque autre machine | inventorie l'hôte et ses conteneurs et l'envoie au principal ; ni base, ni interface, **ni port ouvert** |

## Ajouter une machine

1. Sur le principal, l'assistant demande « Ouvrir d'autres accès ? » : choisissez **Accueillir d'autres machines**, puis l'adresse de la machine vue des autres. Après coup : `sudo argonis setup`.
2. Dans le dashboard, section **Machines** (onglet Cluster des réglages), cliquez **Ajouter une machine** (ou `sudo argonis token` sur le principal). Un jeton `argonis1.…` s'affiche ; il contient l'adresse et l'empreinte du certificat du principal.
3. Sur chaque autre VPS, lancez la même commande d'installation, choisissez **Secondaire** et collez le jeton. Le secondaire s'enregistre, écrit `/etc/argonis/secondary.env`, démarre `argonis-secondary` et envoie son premier inventaire. Il apparaît dans le dashboard sous une minute.

   Sans question : `curl … | sudo sh -s -- secondaire --token argonis1.…` (commande donnée sous « En une commande » dans le dashboard). Sur une machine où le binaire est déjà installé : `sudo argonis secondary join --token argonis1.… [--join https://vps1:8485] [--name vps2]`.

Ouvrez le port 8485 du principal **aux seules adresses IP des secondaires** (pare-feu du VPS ou de l'hébergeur). Un VPN reste possible : mettez alors l'adresse VPN dans `ARGONIS_INGEST_LISTEN`.

`sudo argonis secondary status` vérifie le lien depuis un secondaire : principal joignable, certificat, machine reconnue. `argonis node list` sur le principal affiche chaque machine, son dernier envoi et sa version ; `argonis node revoke <nom>` refuse ses envois et retire ses cibles.

## Ce que fait un secondaire

Il envoie un inventaire toutes les heures (`ARGONIS_SCAN_INTERVAL`) ; seules les images nouvelles sont analysées et transmises. Il envoie d'abord l'hôte et la liste des conteneurs (la machine apparaît tout de suite au principal), puis les images par lots de 5. Un échec est signalé au principal, qui l'affiche sous le nom de la machine. `sudo argonis scan` sur un secondaire envoie un inventaire tout de suite.

Une machine muette depuis plus de trois intervalles est signalée **silencieuse** en haut du dashboard. Le bouton « Analyser maintenant » ne relance que le principal ; le bouton **Scanner** d'une machine relance un secondaire (ci-dessous).

Les conteneurs Coolify déployés sur un serveur distant sont rattachés à leur application comme ceux du principal : le collecteur du principal mémorise la liste des ressources Coolify, et chaque inventaire reçu y est comparé. Le jeton Coolify reste sur le principal.

Mise à jour d'un secondaire : il suit le principal tout seul (voir [Mettre à jour](installer.md#mettre-à-jour)). Sinon, relancez la commande d'installation et choisissez « Mettre à jour » : l'enregistrement est conservé.

## Piloter les secondaires depuis le principal

La section Machines des réglages (onglet Cluster) montre chaque secondaire (version, dernier inventaire, dernière erreur, tâche en cours) avec trois boutons : **Scanner**, **Redémarrer**, **Mettre à jour**.

Le secondaire n'ouvre toujours aucun port : c'est lui qui vient chercher ses tâches chez le principal, une fois par minute. La liste est fermée, jamais une commande libre :

- un inventaire tout de suite ;
- le redémarrage de `argonis-secondary` ;
- la mise à jour vers la dernière release officielle de GitHub, vérifiée par SHA-256 (le principal ne fournit ni adresse ni fichier).

Chaque demande n'est remise qu'une fois, et abandonnée si le secondaire ne l'a pas prise sous 10 minutes. Un principal compromis pourrait donc faire scanner, redémarrer ou mettre à jour les secondaires, jamais y exécuter son propre code.

`ARGONIS_REMOTE_CONTROL=false` dans `/etc/argonis/secondary.env` coupe ce pilotage sur une machine (le bouton affiche alors « pilotage indisponible »). Un secondaire antérieur au pilotage se met à jour une fois à la main (`sudo argonis update`).

## Sécurité du lien

Les secondaires appellent le principal en HTTPS sur un port dédié (8485 par défaut), servi par le processus sans privilèges du dashboard :

- **TLS 1.3 uniquement**, avec l'échange de clés hybride post-quantique X25519MLKEM768 ;
- **certificat épinglé** : le principal génère un certificat auto-signé, et son empreinte SHA-256 fait partie du jeton d'enregistrement (comme pour K3s). Le secondaire refuse tout autre certificat. Pas besoin d'autorité de certification ni de nom de domaine, et pas d'interception possible même sans VPN ;
- **clé par machine** : chaque secondaire génère sa clé Ed25519 sur place (`/var/lib/argonis/node.key`, 0600), qui ne quitte jamais la machine. Chaque envoi est signé et horodaté (5 min de tolérance, gardez NTP actif) ;
- **jeton d'enregistrement** valable 1 h (`argonis token --ttl` pour une autre durée) et réutilisable pendant ce temps, pour ajouter plusieurs machines d'un coup. Seule son empreinte est stockée. Un nom de machine déjà pris ne peut pas être repris avec une autre clé ;
- **cloisonnement** : l'inventaire d'une machine ne peut ni lire ni modifier celui d'une autre, et la taille des envois est bornée ;
- **révocation** : `argonis node revoke <nom>` refuse les envois de la machine et retire ses cibles.
