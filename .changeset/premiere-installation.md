---
"argonis": minor
---

**API :** `POST /api/v1/settings/report` sans aucune destination est refusé comme dans le dashboard (409, code `no_destination`) au lieu d'être accepté puis d'échouer au tour du collecteur.

**Rapport de la semaine :** dix lignes au plus, lisibles sur un téléphone. Le verdict d'abord (« Rien à faire », ou les gestes urgents et le reste compté), trois gestes urgents nommés, ce qui a été corrigé, une ligne sur ce qui a changé sur les machines (muettes et depuis quand, non vérifiées, signaux d'intrusion, machines ajoutées), puis ce qui attend l'éditeur.
