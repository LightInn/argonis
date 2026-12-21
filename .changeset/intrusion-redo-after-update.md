---
"argonis": patch
---

Intrusions :
- Après une mise à jour d'Argonis, le passage d'intrusion se refait peu après le démarrage, sur le principal comme sur un secondaire, au lieu d'attendre l'heure creuse du lendemain. Un contrôle que l'ancienne version ne savait pas faire (par exemple les connexions SSH dans journald) est refait par la nouvelle. Ce passage n'a lieu qu'une fois par démarrage.
- Il était possible, sans se connecter, de faire écrire à Argonis une fausse « connexion de root par mot de passe » depuis l'adresse de son choix : sshd recopie tel quel le nom d'utilisateur proposé par un client refusé. Une connexion n'est désormais lue qu'au début d'un message, et dans `auth.log`, seulement sur les lignes de sshd. Les élévations par `sudo` ou `su` ne comptent jamais.
- Le signal « Connexion de root par mot de passe » donne maintenant le nombre de ces connexions et l'heure de la dernière (UTC). Si une connexion par clé suit de près, depuis la même adresse, il le dit aussi, avec l'empreinte de la clé, si elle est autorisée et le commentaire de sa ligne, sans conclure : c'est le geste de la mise en service de la machine (le mot de passe initial de l'hébergeur, puis le dépôt d'une clé), mais aussi celui de quelqu'un qui a eu le mot de passe et posé sa clé. Le remède donne les deux voies, celle de l'intrus d'abord : « Ce n'est pas vous » retire la clé, bloque l'adresse et ferme la connexion par mot de passe ; « C'est vous » ferme la connexion par mot de passe (`PasswordAuthentication no`, `PermitRootLogin prohibit-password`, `passwd -l root`).
