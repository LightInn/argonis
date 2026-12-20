---
"argonis": minor
---

**API :** `POST /api/v1/settings/report` sans aucune destination est refusé comme dans le dashboard (409, code `no_destination`) au lieu d'être accepté puis d'échouer au tour du collecteur.
