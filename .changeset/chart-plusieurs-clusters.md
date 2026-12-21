---
"argonis": minor
---

Plusieurs clusters dans un seul dashboard : le chart Helm sait être secondaire (`--set mode=secondaire --set clusterName=preprod --set join.token=<jeton>`). Il lit tout son cluster avec les mêmes droits que le principal et lui envoie l'inventaire, sans dashboard ni base ni volume : sa clé est dans un Secret, le jeton ne sert qu'au premier enregistrement, et le secondaire se configure par l'environnement (`ARGONIS_JOIN_TOKEN`), sans fichier à écrire. Côté principal, `secondaries.service.type` (`LoadBalancer` ou `NodePort`) rend la réception joignable d'un autre cluster, et les NOTES donnent la bonne adresse au lieu de la ClusterIP. Dans un pod, le jeton d'ajout donne la commande `helm` du secondaire. Projets présente un pod qui lit tout un cluster « principal · cluster prod » ou « secondaire · cluster preprod », et non plus « nœud ». `docs/kubernetes.md` gagne la section « Plusieurs clusters ».

Registres privés dans un cluster : `registry.existingSecret` donne au chart un compte du registre en lecture (Secret `kubernetes.io/dockerconfigjson`). Il vaut pour tous les espaces de noms, ceux créés plus tard compris, sans droit sur les secrets des équipes ; le geste « accès refusé » le propose en premier et dit ce qu'il ouvre. Le chart liste aussi les nœuds : sans Argonis sur les nœuds, le geste de k3s dit la version du cluster (« Monter k3s 1.35.0+k3s1 du cluster prod ») et vise le canal de sa branche.

Révocation : une machine révoquée ne revient plus avec un jeton d'ajout créé avant sa révocation, même encore valable (un secondaire en pod rejoue son jeton à chaque démarrage) ; il faut un nouveau jeton, et le secondaire le dit.
