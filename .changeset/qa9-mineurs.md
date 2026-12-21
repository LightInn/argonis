---
"argonis": patch
---

Mineurs de la QA 9 :
- plus aucun « (s) » dans ce que l'interface, les messages du collecteur et la ligne de commande écrivent : « ok : 1 destination », « 2 vérifications en échec » ;
- l'Historique ne déborde plus à 375 px : un paquet ou une image longue passe à la ligne, le bouton de repli de la journée reste visible ;
- la fin de support d'une instance Incus ou d'un conteneur Proxmox donne l'instantané à prendre depuis l'hôte, la console où migrer (`incus exec … -- bash`, `pct enter`) et la façon d'y revenir ;
- Elasticsearch et OpenSearch ouverts : seuls les ports ouverts sont dits « en public », le réglage proposé est d'abord `http.host` (celui qu'ouvre le paquet de la 8), et le geste a une commande qui ne change que la ligne lue ;
- les gestes docker compose suivent la version de Compose qui a lancé le conteneur : `docker-compose` pour la v1 (le docker.io de Debian 12), `docker compose` pour la v2, et les deux formes quand elle n'est pas connue.
