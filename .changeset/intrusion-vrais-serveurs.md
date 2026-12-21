---
"argonis": minor
---

**Intrusions, sur de vrais serveurs Debian 12 et 13 :**
- **Secondaires :** un secondaire contrôle maintenant sa propre machine, une fois par jour à l'heure creuse, avec les mêmes contrôles et les mêmes bornes que le principal. Il envoie le résultat au principal. Le principal le range comme celui de ses propres machines : référence à valider, signaux, et alertes envoyées par le collecteur.
- **Machine sans contrôle :** un secondaire dont aucun contrôle n'est arrivé n'est plus absent de la page Intrusions, de l'API ni du MCP. Il y est « non contrôlé », avec la raison : plus ancien que le principal (avec la commande de mise à jour), ou premier contrôle attendu.
  API : champ `uncontrolled` ajouté ; l'état de la machine est `unverified`.
- **Liste à valider :** après la validation d'un premier lot, le reste de la liste n'était plus jamais reclassé. Une liste dressée par une ancienne version restait donc « à regarder » ligne par ligne, sans rien d'attendu : 178 éléments en 167 lignes seules. Les éléments en attente suivent désormais le classement de chaque contrôle : comptes et groupes système, fichiers de paquets non modifiés.
- **Debian 13 :** les fichiers PAM qu'écrit pam-auth-update sont reconnus d'origine. Le gabarit de libpam-runtime, vérifié par sa somme, y ajoute `pam_umask`.
- **Connexions SSH :** elles sont aussi lues quand le serveur SSH est lancé par son socket, une unité par connexion. Si `journalctl` ne lit pas le journal, les fichiers du journal sont lus directement. La lecture est limitée à une minute.
- **`argonis status` sans root sur un secondaire :** la commande dit que la configuration n'est lisible qu'en root et demande `sudo argonis status`. Elle ne conseille plus de refaire le setup.
