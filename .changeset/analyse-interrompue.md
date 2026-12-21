---
"argonis": patch
---

Une analyse coupée par l'arrêt du collecteur n'est plus inscrite comme réussie avec une suite de « context canceled » attribués à ses sources (NVD, KEV, correctifs…). Elle est dite interrompue, en une phrase, sans alerte d'échec, et reprend au redémarrage ; coupée par Ctrl-C dans `argonis scan`, elle n'est pas relancée. Une analyse que rien n'a pu clore (arrêt brutal, mémoire épuisée, plantage) est close en échec au redémarrage, avec où regarder, relancée, et signalée par une alerte même pendant sa relance : une analyse tuée à chaque fois se voit. `last_scan.status` de l'API peut valoir `interrupted`.
