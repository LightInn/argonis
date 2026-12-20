---
"argonis": minor
---

**Bruit de l'hôte :** une faille d'un paquet système de l'hôte sans correctif publié, à EPSS sous 1 % et connue depuis plus de 30 jours, est rangée « probablement non atteignable » (hypothèse) : rien à faire tant que la distribution ne la corrige pas, et elle redevient pertinente dès qu'un correctif paraît. Une faille contestée (« disputed ») est rangée de même, et la règle des fonctionnalités annexes (curl FTP, NTLM…) vaut aussi pour l'hôte. Jamais pour une faille exploitée en vrai (KEV), ni sur une cible exposée ; et la règle sans correctif ne touche ni le noyau qui tourne ni les paquets qui fournissent un service réseau (openssh, serveurs web, bases de données…).

**Paquets installés :** les fiches Debian sont rangées par paquet source (`qemu`) ; chaque constat montre désormais les paquets réellement installés (« installé : qemu-utils », `binaries` dans l'API). Sur Debian et Ubuntu, une faille qui vise une partie absente (l'émulateur `qemu-system-*` quand seul `qemu-utils` est là, `sshd` sans `openssh-server`, le serveur PostgreSQL ou MariaDB quand seule la bibliothèque cliente l'est, le serveur Samba) est rangée « non utilisée ».

**Résumés :** les fiches sans résumé (DEBIAN-CVE-*) reçoivent la première phrase de leurs détails, sinon la description du NIST ; les fiches déjà enregistrées sont reprises au démarrage, et les CVE déjà interrogées auprès du NIST sont redemandées pour recevoir leur description. Dashboard, API, MCP et alertes en ont un.
