---
"argonis": minor
---

Bases en conteneur ouvertes sur Internet : un conteneur ou un pod PostgreSQL, MongoDB, Redis, Valkey, MySQL, MariaDB ou Memcached qui publie son port sur une adresse ouverte reçoit le même geste urgent « Fermer … à Internet » qu'une base de l'hôte. Le geste rappelle que Docker ouvre ce port avant ufw. Il dit comment le retirer selon ce qui gère le conteneur : docker compose, Coolify (y compris par son relais `-proxy`), Kubernetes ou `docker run`. Il donne aussi comment le vérifier. Ses failles exploitées sans correctif s'y rangent, sans second geste « Réduire l'exposition ».
