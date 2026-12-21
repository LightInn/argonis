# Banc « hôte à bases » réel dans Docker

Une machine Debian 12 avec systemd et cinq vraies bases installées depuis leurs paquets, comme
un serveur qu'Argonis lit en service sur l'hôte. Le banc éprouve ce que les tests ne font que
simuler :
- la détection des services ;
- leur état et leurs adresses d'écoute, lus dans `/proc` ;
- leur configuration (authentification) ;
- la recherche des sauvegardes ;
- la fin de support d'une branche.

Il éprouve surtout les commandes que les gestes proposent, exécutées pour de vrai dans la
machine.

Il faut Docker (un conteneur privilégié : systemd y tourne en PID 1) et un accès réseau :
- Docker Hub pour `debian:bookworm` ;
- apt.postgresql.org, repo.mongodb.org et artifacts.elastic.co (environ 1,5 Go d'image) ;
- OSV.dev et endoflife.date, comme en production.

Rien n'est installé sur la machine. Tout ce que le banc crée porte l'étiquette
`argonis.banc=hote` : le conteneur `argonis-banc-db-1` et l'image `argonis-banc/db1:local`.
`down` retire le conteneur et garde l'image, que `down image` retire aussi.

## Déroulé

```sh
export ARGONIS_BIN=$PWD/argonis              # facultatif : le binaire de « make build » ; sinon celui de l'image
tools/hote-banc/banc.sh up                   # image (10 min la première fois), db1, bases configurées
tools/hote-banc/banc.sh argonis              # http://127.0.0.1:8650, compte argonis ; première analyse en 1 min
tools/hote-banc/banc.sh analyse
tools/hote-banc/banc.sh services             # ce qu'Argonis voit de chaque base
tools/hote-banc/banc.sh gestes               # chaque geste, sa commande en tête
tools/hote-banc/banc.sh exec '<commande>'    # exécuter une commande proposée, puis « analyse »
tools/hote-banc/banc.sh durcissement retire  # voir ci-dessous ; « remet » pour revenir aux unités Debian
tools/hote-banc/banc.sh down
```

Le mot de passe du dashboard est dans `$BANC_DIR/ui-password`, par défaut
`/tmp/argonis-hote-banc`.

## Ce qui est en place

| Base | Paquet | Écoute | Authentification | Sauvegarde |
|---|---|---|---|---|
| PostgreSQL 13 | `postgresql-13` (PGDG), branche finie en novembre 2025 | `*:5432` | `host all all 0.0.0.0/0 trust` | aucune |
| MariaDB 10.11 | Debian | `0.0.0.0:3306` | comptes par défaut (root par socket) | mysqldump par `/etc/cron.d/sauvegarde-mariadb`, un dump dans `/var/backups/mariadb` |
| Redis 7.0 | Debian | `0.0.0.0:6379` | aucune, `protected-mode no` | — |
| MongoDB 8.0 | mongodb-org | `127.0.0.1:27017` | aucune (réglage par défaut) | aucune |
| Elasticsearch 8 | elastic.co | `*:9200` (`http.host: 0.0.0.0`, écrit par le paquet) | `xpack.security.enabled: false` | — |

Une interface factice `pub0` porte 203.0.113.10/24 : une adresse de documentation, jamais routée,
mais globale pour Argonis. La machine se présente donc comme joignable d'Internet. Le collecteur
tourne en root dans db1, sans Docker (`ARGONIS_DOCKER=false`).

## Ce qu'on doit voir

1. **Avec les unités Debian telles quelles :**
   - « Fermer à Internet » pour PostgreSQL, Redis, MariaDB et Elasticsearch ;
   - « Protéger » pour Redis, MongoDB, Elasticsearch et PostgreSQL (trust) ;
   - « Migrer PostgreSQL 13 » ;
   - « Sauvegarder » pour MongoDB et PostgreSQL.

   Les unités de Redis, MariaDB et Elasticsearch isolent le service (`ProtectSystem`,
   `PrivateTmp`…), et systemd lui donne alors son propre espace de montage. Tant que le
   collecteur prend un processus d'un autre espace de montage pour un conteneur, ces trois
   services sont « installés, arrêtés », et leurs gestes « Fermer » manquent.
   `durcissement retire` les fait voir tels qu'ils seraient sans ce durcissement.
2. **Chaque commande proposée,** exécutée par `exec`, fait ce qu'elle dit :
   - le service reste démarré ;
   - `ss -ltn` ne montre plus que 127.0.0.1 ou [::1] ;
   - à l'analyse suivante, le geste disparaît.
3. **La migration de PostgreSQL 13,** suivie à la lettre (`apt install postgresql-19`,
   `pg_upgradecluster 13 main`), garde les données. Le geste disparaît une fois l'ancienne
   branche retirée (`pg_dropcluster 13 main`, `apt purge postgresql-13`).
