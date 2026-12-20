---
"argonis": minor
---

**Réglages, Connecteurs :** une fois le jeton GitHub en lecture collé, Argonis liste les dépôts auxquels il donne accès (privés compris) et on coche ceux à surveiller ; la saisie manuelle reste, et accepte `organisation/nom`. Chaque dépôt ajouté est vérifié aussitôt avec le jeton, et un dépôt illisible dit quel droit manque (« Contents » ou « Pull requests » en lecture). Le rattachement d'un dépôt aux cibles ne se demande plus que lorsqu'Argonis ne sait pas trancher, par une liste déroulante des cibles connues. Les registres et préfixes d'images vus dans l'inventaire se cochent comme « développés par vous ». Chaque liste a un exemple tiré de ce qu'Argonis a vu et vérifie la saisie pendant la frappe. **API :** `repo_catalog` et `POST /api/v1/settings/repo-catalog`, `connector_test.repos[].missing` (voir `docs/api.md`).
