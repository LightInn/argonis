---
"argonis": patch
---

**Services durcis par systemd : vus comme ils tournent.** Redis, MariaDB et Elasticsearch installés par paquets sur Debian étaient dits « installés, arrêtés », sans geste « Fermer à Internet », et leur geste « Protéger » affirmait « n'est pas ouvert sur Internet ». Leurs unités (`ProtectSystem`, `PrivateTmp`…) leur donnent un espace de montage à part, qu'Argonis prenait pour un conteneur. Un conteneur se reconnaît désormais à son espace de PID, ou à un exécutable qui n'est pas celui de l'hôte. Un service durci reste un service de l'hôte, avec son état, ses ports et ses gestes. Un processus zombie ne compte plus comme un service qui tourne. Le geste « Protéger » ne dit « pas ouvert sur Internet » que s'il l'a lu : un service arrêté est dit arrêté, et un service dont les processus n'ont pas pu être lus a une exposition inconnue, à vérifier.
