---
"argonis": minor
---

Intrusion : la mise en route ne montre plus que les vraies décisions. Sur une machine neuve, ce qui vient de la distribution, de cloud-init, de Docker, de Coolify ou de k3s est reconnu « d'origine », avec sa provenance :
- fichiers de PAM écrits par pam-auth-update (vérifiés règle par règle contre les profils des paquets) ;
- réglages SSH qui ne font que restreindre l'accès ;
- sudo du compte par défaut posé par cloud-init ;
- clé SSH donnée à l'hébergeur, ou celle de Coolify ;
- ports publiés par les conteneurs de Coolify ;
- unité de k3s qui ne lance que k3s ;
- ports de la boucle locale, et groupes de l'installateur sans droit d'administration.

Il reste à relire 8 éléments au lieu de 21 sur une Debian 13 installée, 9 au lieu de 27 sur une Ubuntu 24.04 chez un hébergeur, 11 au lieu de 44 sur un hôte Coolify, 13 au lieu de 38 sur un nœud k3s. Les ports IPv4 et IPv6 d'un même service se relisent sur une ligne, et un port publié par un autre conteneur dit lequel.

Chaque élément à relire dit, en une phrase, ce qu'il est, pourquoi il est montré et quoi faire s'il n'est pas de vous, avec la commande (« verrouillez-le sans le supprimer (usermod -L -e 1 ubuntu) »). Chaque signal donne la commande pour vérifier (`ssh-keygen -lf`, `ss -lntup`, `dpkg --verify`…) et celle pour revenir en arrière ; l'API les ajoute (`if_not_mine`, `verify`, `undo`).
