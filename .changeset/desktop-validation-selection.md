---
"argonis-desktop": minor
---

Intrusions : une référence se valide en laissant des éléments de côté (serveur v0.20). Dans le desktop, chaque élément d'une liste ou d'un lot déplié a un interrupteur ; éteint, il n'est pas validé (« J'ai relu : valider 3, laisser 2 de côté », « Valider les 12 (2 de côté) ») et attend, en signalant s'il change. Le MCP `argonis_intrusion_validate` accepte `except` (tout sauf ces éléments) et `only` (exactement ceux-là), avec la même règle : liste montrée, accord obtenu, `pending_digest` ; un `except` qui laisse passer un accès à relire seul demande `all`. Un serveur plus ancien, qui validerait toute la liste, est sondé d'abord et ne reçoit rien.
