---
"argonis": minor
---

Bases sans sauvegarde : Argonis cherche, sans rien exécuter, la sauvegarde de PostgreSQL, MySQL, MariaDB et MongoDB. Il regarde la configuration de pgBackRest, barman et borgmatic, l'`archive_command`, les tâches cron et les minuteurs systemd (pg_dump, mysqldump, mongodump, wal-g, restic…), ainsi que les dumps récents de `/var/backups`. Pour Coolify, il lit les sauvegardes planifiées de chaque base. Une base sans sauvegarde trouvée a un geste d'entretien, jamais urgent : « Sauvegarder PostgreSQL 16 sur db1 (aucune sauvegarde trouvée) », ou « (dernière réussie il y a 9 jours) » dans Coolify. Le bouton « Sauvegardée ailleurs » le fait taire.
