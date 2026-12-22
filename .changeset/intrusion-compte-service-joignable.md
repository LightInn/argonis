---
"argonis": patch
---

Intrusions : un compte de service avec un shell n'est signalé que si quelque chose l'ouvre.

- Le signal « Compte de service … avec un shell de connexion » ne naît plus pour un compte que personne ne peut ouvrir, comme le `postgres` que crée Debian (shell `/bin/bash`, mot de passe verrouillé, aucune clé SSH). Le compte est alors attendu, avec sa raison : « compte du paquet postgresql (shell /bin/bash) : mot de passe verrouillé, aucune clé SSH ».
- Le signal naît dès qu'une porte s'ouvre, et dit laquelle :
  - un mot de passe utilisable ;
  - une clé SSH dans le dossier du compte, ou dans le fichier que nomme `AuthorizedKeysFile`. Un chemin absolu compte même pour un compte sans dossier, comme `/nonexistent` ;
  - `AuthorizedKeysCommand`, `TrustedUserCAKeys` ou `HostbasedAuthentication yes`, lus aussi dans les fichiers inclus par `Include` ;
  - un fichier de clés illisible.
- Un signal déjà ouvert pour un compte redevenu fermé se clôt seul. La raison est ajoutée à son suivi (« clos seul : … »), après la justification d'un risque accepté, qu'elle ne remplace pas. Cela vaut aussi pour les secondaires.
- La commande « vérifier » d'un compte n'appelle plus `last`, absent de Debian 13. Elle lit dans le journal (`journalctl -g`) les connexions SSH du compte, puis, à part, ses sessions ouvertes par `su`, `sudo` ou `login`, sans que celles de cron prennent la place. Elle marche sur Debian 12 comme 13.
- Bloquer une adresse passe par `nft`, installé d'office sur Debian 12 et 13, au lieu de `ufw`, qui ne l'est pas ; `ufw deny from` est donné à côté. Toutes ces commandes se lancent telles quelles sous bash comme sous fish.
