---
"argonis": minor
---

Kubernetes : un objet posé par un opérateur (ECK, CloudNativePG, Strimzi…) se met à jour par la ressource dont il vient, que le geste nomme. `kubectl set image` n'est plus proposé pour lui, ni pour une image qu'un de vos dépôts déclare. Flux et Argo CD sont reconnus sur cette ressource. Avec le chart Helm, mettez-le à jour pour accorder la lecture de ces ressources.
