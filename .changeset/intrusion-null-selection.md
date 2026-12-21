---
"argonis": patch
---

Intrusions : l'API refuse maintenant `only`, `except` ou `keys` à `null` (400), comme une liste vide, et rien n'est validé. Avant, `null` (ce qu'envoie un client Go pour une liste nil) validait toute la référence relue. Seul un champ absent valide toute la liste. Le dashboard répond aussi 400 « lot illisible » à un lot vide ou mal formé, au lieu de 409 « Un lot a changé ».
