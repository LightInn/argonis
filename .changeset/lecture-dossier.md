---
"argonis": minor
---

**Accès en lecture limité à un dossier :** pour une flotte partagée entre clients ou équipes, un code d'invitation en lecture se limite à un dossier (menu « Voit » de Réglages › Accès, ou `argonis passkey add --lecture --dossier nom`). Le lecteur ne voit que les cibles de ce dossier sur toutes les pages qu'il ouvre ; les pages de toute la flotte (machines, intrusions, veille, historique) lui sont refusées, et toute page nouvelle aussi tant qu'elle n'est pas relue. La page Accès dit ce que voit chaque passkey. Un appareil de l'application desktop se limite de même (`argonis device pair --dossier nom`) : lecture seule de ce dossier, son MCP compris (API : code d'erreur `forbidden`).
