---
"argonis-desktop": patch
---

Accès limité à un dossier : la fiche d'une faille que ce dossier n'a pas (404 depuis la v0.19) est dite « absente de ce que voit cet accès », sans conclure qu'elle n'existe pas, dans le desktop comme dans le MCP ; elle ne passe plus pour une erreur du serveur. Une faille inconnue d'un accès complet reste « inconnue de ce serveur ». Un fichier que le contrôle d'intrusion ne peut pas lire prend le titre de l'Aperçu comme le dashboard : « Un fichier que le contrôle ne peut pas lire sur srv-a ».
