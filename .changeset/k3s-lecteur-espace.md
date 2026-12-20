---
"argonis": patch
---

K3s : un agent ne laisse ses pods qu'à un Argonis de cluster installé dans l'espace de noms de la release (`argonis`, ou `ARGONIS_CLUSTER_NAMESPACE`), et voit ce lecteur même derrière de nombreux secondaires en DaemonSet.
