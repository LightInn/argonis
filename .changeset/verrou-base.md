---
"argonis": patch
---

**Démarrage :** ouvrir une base à jour n'y écrit plus rien. Le dashboard (et `argonis update`, `export`…) ne pouvait pas démarrer tant que le collecteur écrivait (« database is locked »), et restait injoignable après une mise à jour. Le collecteur attend aussi le verrou une minute au lieu de perdre des fiches.
