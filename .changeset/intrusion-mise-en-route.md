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

Après la validation, une mise à jour de paquets ordinaire ne produit plus aucun signal : un fichier qui redevient exactement celui de son paquet met la référence à jour. Ce que vous ajoutez vous-même arrive en signal qui dit ce qui a changé (avant → après) : clé SSH, tâche planifiée, compte, membre d'un groupe, port. Un ajout démontrablement d'origine, comme le fichier d'un paquet que vous venez d'installer, reste signalé, mais en gravité basse.

Alertes d'intrusion : une par machine et par contrôle, pour ce qui vient réellement de changer (règle absolue, ou écart à la référence validée, à partir du seuil), lisible seule : la machine, le changement, combien d'autres, et « Pas vous : » suivi du premier geste. La mise en route sur plusieurs machines et le premier contrôle après une mise à jour d'Argonis n'envoient qu'un message pour tout le parc.

Ce que le contrôle ne voit pas est dit une fois, replié en bas de la page : un rootkit dans le noyau, ce qui ne vit qu'en mémoire, l'intérieur des conteneurs et des pods, un attaquant root qui réécrit ses traces jusqu'à la base des paquets.

Un écart qui ouvre un accès est désormais de gravité haute, et alerte au seuil par défaut : membre ajouté à un groupe d'administration, tâche planifiée ou unité systemd hors paquet, port joignable depuis le réseau (clé SSH, compte de connexion, sudoers et fichiers de démarrage l'étaient déjà).

Une reconnaissance par le contenu (sudoers de cloud-init, unité de k3s, réglage SSH…) ne sert qu'à replier la référence initiale : après validation, un tel fichier ajouté ou modifié reste grave et alerte, quel que soit son déguisement. Seul un fichier identique à celui de son paquet, ou un élément qui ne donne aucun accès (compte système sans shell, groupe sans droit, port local), est rabaissé. L'unité de k3s n'est reconnue que ligne par ligne, sans `Environment=`, et son fichier d'environnement est suivi ; le sudoers de cloud-init ne l'est que pour le compte par défaut que cloud-init a réellement créé. Sur la page, « revenir en arrière » se replie derrière « vérifier ».

Quand une mise à jour d'Argonis fait suivre à un contrôle un nouveau genre d'élément (ici, les fichiers d'environnement des unités, comme `k3s.service.env`), ce qu'il découvre va dans la liste à relire au lieu d'ouvrir un signal : une référence validée avant ne pouvait pas le contenir. Ce qui apparaît en même temps et qu'elle aurait pu contenir reste un écart.
