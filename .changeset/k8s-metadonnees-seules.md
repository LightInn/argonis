---
"argonis": patch
---

Kubernetes : la lecture des Deployments, StatefulSets et DaemonSets ne ramène plus que leurs métadonnées, sans leurs variables d'environnement. Le chart dit franchement ce qu'accorde `rbac.readPullSecrets` : la lecture de presque tous les secrets du cluster.
