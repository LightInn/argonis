---
"argonis": minor
---

Geste de k3s sans Argonis sur les nœuds (issue 42) : il compare la version des nœuds, que la liste des nœuds donne pour leur kubelet, à la dernière de leur branche, lue une fois par jour aux serveurs de canaux de k3s et de RKE2 (`update.k3s.io`, `update.rke2.io`) et coupée par le même réglage que la dernière version d'Argonis. Il ne se propose que si une version plus récente existe : « Monter k3s v1.35.0+k3s1 → v1.35.12+k3s1 du cluster prod », jusqu'aux failles de ses composants. À jour, il disparaît et ses failles attendent un correctif. Si la version des nœuds ou la dernière publiée manque, Argonis ne compte plus de failles corrigées : « Donner la version de k3s du cluster prod », en entretien, avec la façon de la donner. Plusieurs clusters à la même version ne font qu'un geste, et une décision prise sur le geste d'une distribution tombe quand une version plus récente paraît.
