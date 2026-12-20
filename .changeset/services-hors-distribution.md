---
"argonis": minor
---

**Serveurs hors distribution :** un serveur installé depuis le dépôt de son éditeur (MongoDB, PostgreSQL du PGDG, Redis de packages.redis.io, MySQL…) ou à la main n'est pas décrit par OSV et n'avait aucune faille. Argonis les rapproche désormais par leur CPE dans la base NVD du NIST : chaque produit est lu une fois par jour, au rythme permis par la clé NVD, et les plages de versions sont relues une à une (préversions, « toutes les versions » sans borne, conditions Windows, macOS ou propres à une distribution écartées). Leurs failles sont des constats ordinaires, rangés sous le geste du service.

**Version d'un serveur sans paquet :** lue sans rien exécuter, dans le chemin de son binaire (`/opt/mongodb-linux-x86_64-7.0.5/bin/mongod`) ou dans une marque sûre du binaire (nginx, Apache httpd, PostgreSQL, MariaDB). Sans version lisible, le geste du service le dit et explique comment la relever.

**Service arrêté ou local :** une faille d'un service de l'hôte installé mais arrêté, ou qui n'écoute que sur la boucle locale, est rangée « probablement non atteignable », avec cette raison (fait observé), quand la source ne livre que le serveur (pas sa bibliothèque cliente, comme `libpq5`). Jamais pour une faille exploitée en vrai (KEV), et l'écoute locale ne change rien à une faille qui s'exploite déjà depuis la machine.

**Noms d'invité d'un secondaire :** les noms d'instance et de projet Incus et le numéro d'un conteneur Proxmox envoyés par un secondaire sont vérifiés à l'ingestion et protégés dans les commandes `incus exec` et `pct exec` proposées.

**Services d'une machine d'un regard :** la fiche d'une machine compte ses services qui tournent, ouverts sur Internet, en retard ou en fin de support, et donne pour chacun ses failles pertinentes ouvertes et d'où vient sa version. L'API desktop et `argonis_target` ajoutent les mêmes champs (`running`, `local_only`, `behind`, `vulns`, `urgent`, `priority`, `services_summary`).
