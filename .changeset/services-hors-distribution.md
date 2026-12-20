---
"argonis": minor
---

**Serveurs hors distribution :** un serveur installé depuis le dépôt de son éditeur (MongoDB, PostgreSQL du PGDG, Redis de packages.redis.io, MySQL…) ou à la main n'est pas décrit par OSV et n'avait aucune faille. Argonis les rapproche désormais par leur CPE dans la base NVD du NIST : chaque produit est lu une fois par jour, au rythme permis par la clé NVD, et les plages de versions sont relues une à une (préversions, « toutes les versions » sans borne, conditions Windows, macOS ou propres à une distribution écartées). Leurs failles sont des constats ordinaires, rangés sous le geste du service.
