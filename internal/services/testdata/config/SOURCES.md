# Fichiers de configuration de test

Ces arborescences servent de racines (`root`) à `ReadConfig`, comme le / d'une machine.

- `pg-image-trust/data` et `pg-image-scram/data` sont de vrais fichiers. Ils ont été générés le 2026-12-20 par l'entrypoint officiel de l'image `postgres:18-alpine` (`postgres@sha256:77f585114c32fbca283dc835b0596f4e52b51b4c6662d7810b2f4084f60a1873`), lancée sans réseau avec `PGDATA=/data` :
  - `pg-image-trust` : avec `POSTGRES_HOST_AUTH_METHOD=trust`. L'image écrit `listen_addresses = '*'` et ajoute `host all all all trust` à la fin de `pg_hba.conf`.
  - `pg-image-scram` : avec `POSTGRES_PASSWORD`, ce qui donne `host all all all scram-sha-256`.
- `deb-safe` reprend des extraits fidèles des fichiers livrés par Debian 12 et par MongoDB :
  - `/etc/postgresql/15/main/postgresql.conf` et `pg_hba.conf` (postgresql-common) ;
  - `/etc/redis/redis.conf` (redis-server 7.0) ;
  - `/etc/mongod.conf` (mongodb-org-server), où seuls `security:` et `authorization: enabled` sont ajoutés ;
  - `/etc/mysql/my.cnf` → `/etc/alternatives/my.cnf` → `/etc/mysql/mariadb.cnf` et `mariadb.conf.d/50-server.cnf` (mariadb-server 10.11), avec les mêmes liens symboliques.
- `deb-open` reprend les mêmes fichiers avec les réglages dangereux qu'Argonis doit relever :
  - PostgreSQL : `listen_addresses = '*'` et `trust` pour `0.0.0.0/0` et pour `10.0.0.0 255.0.0.0` ;
  - Redis : `bind 0.0.0.0` et `protected-mode no` ;
  - MongoDB : `bindIpAll: true`, sans `security` ;
  - MariaDB : `bind-address = 0.0.0.0` et `skip-grant-tables`.

  `50-client.cnf` contient un faux mot de passe : le test vérifie qu'il ne sort jamais.
