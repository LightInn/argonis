---
"argonis": minor
---

**Plusieurs clusters Kubernetes :** chaque pod porte le nom de son cluster (`ARGONIS_CLUSTER_NAME`, valeur `clusterName` du chart, sinon l'empreinte de son autorité de certification). Dès que deux clusters sont connus, le projet d'un pod en est suivi (« boutique (prod-eu) »), pour que deux clusters aux mêmes espaces de noms ne se mélangent ni dans les projets ni dans les gestes. L'API ajoute `cluster` aux cibles, aux constats et aux cibles des gestes.
