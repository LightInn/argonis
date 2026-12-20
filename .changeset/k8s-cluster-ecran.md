---
"argonis": minor
---

Kubernetes à l'écran : Projets montre le cluster et l'espace de noms d'un pod, sa fiche le cluster, l'espace de noms, la charge de travail, le conteneur et les nœuds. Un geste sur un pod commence par où agir (charge, conteneur, espace de noms, cluster, nœuds) et rappelle de vérifier le contexte kubectl avant une commande manuelle ; pour une release Helm, il nomme le chart et sa version et garde cette version dans `helm upgrade`. Un CronJob ne reçoit plus de `kubectl rollout restart`, qui ne s'applique pas à lui.
