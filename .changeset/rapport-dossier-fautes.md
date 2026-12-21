---
"argonis": patch
---

**Dossiers :** avec une destination dédiée au rapport de la semaine (`ARGONIS_REPORT_WEBHOOK`), les destinations d'alerte réservées à un dossier reçoivent de nouveau le rapport de leur dossier, et son lien ouvre la page À faire sur ce dossier (`/correctifs?dossier=…`). Une faute de frappe n'est plus acceptée sans rien dire : un préfixe de motif proche d'un champ (`projet:` au lieu de `project:`) et une étiquette mal écrite d'une famille connue (`exposition:privé`, `env:production`) sont refusés, dans Réglages › Dossiers comme dans « Ranger dans un dossier », avec la valeur sans doute voulue (« vouliez-vous exposition:interne ? »).
