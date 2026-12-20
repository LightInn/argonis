---
"argonis": minor
---

Noyau : les failles du noyau qui tourne ne noient plus le reste. Un seul geste « Noyau » par machine sur la page À faire : mettre à jour le noyau puis redémarrer quand la distribution publie un noyau qui corrige des failles, redémarrer quand le noyau corrigé est déjà installé, sinon « rien à faire avant le prochain noyau de la distribution » (ses failles comptent en attente). Une faille du noyau exploitée en vrai reste urgente et nommée. Dans la liste Failles et sur la fiche d'une machine, ces failles se replient en une ligne dépliable (`fold=0` déplie tout), sans changer les totaux. API : action `kind: "kernel"` et champ `kernels` du plan (voir `docs/api.md`).
