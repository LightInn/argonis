---
"argonis": minor
---

Chart Helm : `rbac.pullSecrets` nomme les secrets de registre à lire (`espace/nom`) ; un Role par espace de noms, limité à ces noms, remplace le `get` sur tous les secrets du cluster de `rbac.readPullSecrets`.
