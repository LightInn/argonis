---
"argonis": patch
---

Une analyse coupée par l'arrêt du collecteur n'est plus inscrite comme réussie avec une suite de « context canceled » attribués à ses sources (NVD, KEV, correctifs…). Elle est dite interrompue, en une phrase, sans alerte d'échec, et reprend au redémarrage, y compris après un arrêt brutal. `last_scan.status` de l'API peut valoir `interrupted`.
