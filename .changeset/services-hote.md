---
"argonis": minor
---

**Services de l'hôte :** Argonis reconnaît les services installés directement sur une machine, hors conteneur (PostgreSQL, MariaDB, MySQL, MongoDB, Redis, Valkey, Memcached, nginx, Apache httpd, HAProxy, OpenSSH) : version installée, s'il tourne, sur quelles adresses il écoute, et donc s'il est joignable de l'extérieur. Un service qui écoute en public rend ses failles « exposées » pour la priorité ; un paquet du dépôt de l'éditeur (PGDG, MongoDB…) est signalé comme tel. Les secondaires envoient leurs services au principal. La fiche d'une machine les montre, l'API (`services` des cibles `host` dans la synthèse) et `argonis_target` aussi.

**Fin de support et geste par service :** les branches et dernières versions des services viennent d'endoflife.date, lues une fois par jour par le collecteur (réglage `connectors.eol`, `ARGONIS_EOL_URL=off` pour couper). Le plan d'action gagne le geste `service` : « Mettre à jour PostgreSQL 15.4 → 15.9 sur db1 », avec la commande quand elle est sûre, ou « Migrer MongoDB 5.0 (plus maintenu depuis oct. 2024) sur db1 » — le seul geste possible pour MongoDB, que les avis OSV ne décrivent pas.
