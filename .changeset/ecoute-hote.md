---
"argonis": minor
---

**Écoute de l'hôte :** le collecteur relève toutes les sockets en écoute de l'hôte (TCP et UDP) et les rattache aux paquets qui les ouvrent (listes de fichiers de dpkg). Quand ce relevé est complet, un paquet à démon qui n'écoute pas (openssh-server, samba…) n'est plus gardé « par prudence » : ses failles sans correctif peuvent passer en bruit comme les autres. Le relevé reste « inconnu », et rien n'est masqué de ce fait, dès qu'une socket n'est pas expliquée : socket du noyau, port tenu seulement par systemd ou inetd (activation par socket), processus illisible, machine sans dpkg. Un démon lancé par un interpréteur (Tomcat sur java, RabbitMQ sur beam.smp, un démon Python) est rattaché au paquet de l'unité systemd qui l'a démarré ; sans unité empaquetée, le relevé reste inconnu. Un démon qui écoute n'est jamais masqué. Les secondaires plus anciens n'envoient pas ce relevé : rien ne change pour eux.
