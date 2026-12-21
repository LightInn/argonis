---
"argonis": minor
---

Bases mal réglées : le collecteur lit les fichiers de configuration de PostgreSQL, MongoDB, Redis, Valkey, MySQL et MariaDB, sans rien exécuter ni se connecter. Il relève quatre réglages qui livrent la base à qui la joint :

- Redis ou Valkey sans mot de passe et sans mode protégé ;
- MongoDB sans authentification ;
- `trust` dans `pg_hba.conf` pour une adresse non locale ;
- `skip-grant-tables`.

Chaque constat donne le fichier et la ligne, jamais la valeur. Une base ouverte sur Internet les porte dans son geste « Fermer », en tête de tout. Une base locale gagne un geste « Protéger », avec la vérification et, quand elle ne coupe rien, la commande qui corrige la ligne. La fiche machine les montre à côté de chaque service.
