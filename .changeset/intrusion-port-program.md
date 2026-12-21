---
"argonis": minor
---

Intrusions : chaque port en écoute nomme le programme qui l'écoute.

Cela vaut pour la liste à relire, les lots, le signal d'un port apparu et l'alerte. Avant, la page disait seulement « trouvez le programme qui écoute (`ss -lntup …`) ».

- Le collecteur, qui tourne en root, lit lui-même `/proc`, comme pour l'écoute de l'hôte, sans rien exécuter. Il donne le nom du processus, puis son unité systemd, son paquet, ou son exécutable s'il est hors paquet. Pour le processus d'un conteneur, il donne le conteneur et son image, ou le pod Kubernetes. Derrière `docker-proxy`, il nomme le conteneur qui publie le port.
- « Si ce n'est pas vous » dit comment arrêter ce programme : `systemctl disable --now …`, `docker stop …`.
- C'est pareil sur les secondaires et dans les conteneurs Incus. Dans une machine virtuelle, la commande `ss` reste.
- Le programme n'entre pas dans l'empreinte du port. Un redémarrage ou un nouveau déploiement ne crée donc pas d'écart.
- API et MCP : nouveau champ `program` dans `pending_entries`, `pending_lots` et les signaux (champ ajouté).
