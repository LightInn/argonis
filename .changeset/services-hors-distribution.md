---
"argonis": minor
---

**Serveurs hors distribution :** un serveur installé depuis le dépôt de son éditeur (MongoDB, PostgreSQL du PGDG, Redis de packages.redis.io, MySQL…) ou à la main n'est pas décrit par OSV et n'avait aucune faille. Argonis les rapproche désormais par leur CPE dans la base NVD du NIST : chaque produit est lu une fois par jour, au rythme permis par la clé NVD, et les plages de versions sont relues une à une (préversions, « toutes les versions » sans borne, conditions Windows, macOS ou propres à une distribution écartées). Leurs failles sont des constats ordinaires, rangés sous le geste du service.

**Version d'un serveur sans paquet :** lue sans rien exécuter, dans le chemin de son binaire (`/opt/mongodb-linux-x86_64-7.0.5/bin/mongod`) ou dans une marque sûre du binaire (nginx, Apache httpd, PostgreSQL, MariaDB). Sans version lisible, le geste du service le dit et explique comment la relever.
