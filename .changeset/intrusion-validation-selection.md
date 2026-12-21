---
"argonis": minor
---

Intrusions : l'API (et donc l'application desktop et son MCP) valide une **sélection** de la référence relue. Il y a deux formes : `except`, toute la liste sauf quelques lignes (deux ports à fermer d'abord, par exemple), et `only`, exactement certaines lignes. La sélection est toujours liée au `pending_digest` de la liste vue : si la liste a bougé, rien n'est validé. Comme dans le dashboard, ce qui est laissé de côté reste en attente et signale s'il change. La réponse dit combien d'éléments attendent encore (`pending`).
