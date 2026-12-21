---
"argonis": patch
---

Une analyse coupée par l'arrêt du collecteur n'est plus inscrite comme réussie avec une suite de « context canceled » attribués à ses sources (NVD, KEV, correctifs…). Elle est dite interrompue, en une phrase, sans alerte d'échec, et reprend au redémarrage ; coupée par Ctrl-C dans `argonis scan`, elle n'est pas relancée. Une analyse que rien n'a pu clore (arrêt brutal, mémoire épuisée, plantage) est close en échec au redémarrage, avec où regarder, relancée une fois, et signalée par une alerte même pendant sa relance. Coupée net de nouveau, elle n'est plus relancée aussitôt : l'analyse planifiée attend son intervalle, pour ne pas boucler en silence. `last_scan.status` de l'API peut valoir `interrupted`.
