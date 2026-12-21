---
"argonis": patch
---

**Migrer un service : un chemin faisable.** Le geste de migration commence par une sauvegarde qu'on peut faire, suit le chemin de montée que l'éditeur impose, puis donne une vérification qui fonctionne.
- **Elasticsearch :** il passe par la dernière 7.17 puis par la dernière 8.19 avant la 9, et rappelle de réindexer les index créés avant la 8. Il se sauvegarde par un instantané (`path.repo`, `PUT _snapshot/…?wait_for_completion=true`) et se vérifie par son API (`curl … | grep '"number"'`), au lieu de `elasticsearch --version`, absent du PATH et qui ne tourne pas en root.
- **OpenSearch :** il passe par la dernière 2.19 avant la 3.
- **MongoDB :** une série à la fois (5.0 → 6.0 → 7.0 → 8.0).
- **MySQL :** une série LTS à la fois (5.7 → 8.0 → 8.4), sans `mysql_upgrade` depuis la 8.0.16.
- **MariaDB :** `mariadb-upgrade`.
- **PostgreSQL :** directement, par `pg_upgrade`.

Le geste ne parle plus d'une commande de sauvegarde quand il n'en donne pas, par exemple dans une instance. Les noms de produits s'élident : « d'Elasticsearch ».
