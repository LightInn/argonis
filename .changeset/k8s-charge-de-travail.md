---
"argonis": minor
---

Kubernetes, Argonis en service sur chaque nœud : les réplicas d'un même Deployment, DaemonSet ou StatefulSet répartis sur plusieurs nœuds forment une seule ligne dans Projets et sur la carte de l'aperçu, et une seule cible dans les gestes, avec la liste de ses nœuds (`nodes` dans `actions[].targets[]` de l'API) ; une image construite par vous se reconstruit par un seul geste pour tout le cluster. Un Job terminé ne fait plus de cible, et un CronJob en garde une entre deux exécutions (état « scheduled », image de la dernière exécution) au lieu d'apparaître et disparaître d'un tour à l'autre.
