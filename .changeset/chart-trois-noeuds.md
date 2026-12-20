---
"argonis": minor
---

Chart Helm : le rôle du cluster se limite à des listes (plus de `get` sur les pods et les services), vérifié contre un vrai k3s. Nouvelle valeur `secondaries` qui ouvre la réception des secondaires (port 8485 sur le service) pour que les nœuds envoient l'inventaire de leur système. Les valeurs et les NOTES expliquent le nom du cluster à choisir avant la première analyse, le volume `local-path` attaché à un nœud et l'unique collecteur ; elles préviennent aussi quand la release n'est pas dans l'espace de noms `argonis`. Le rôle Ansible transmet enfin `argonis_primary_url` au secondaire (`--join`). Le README guide une première installation sur trois nœuds k3s.
