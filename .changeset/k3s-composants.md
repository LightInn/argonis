---
"argonis": minor
---

k3s et RKE2 : coredns, traefik, metrics-server, local-path-provisioner et le répartiteur `svclb-*` (charts `rke2-*` pour RKE2) sont reconnus comme des composants de la distribution, qui les réécrit à chaque démarrage. Leurs failles se rangent sous le geste de k3s du cluster (« … : corrige aussi traefik et coredns (12 failles) »), ou sous « Monter k3s du cluster prod » quand aucun nœud n'envoie son inventaire, au lieu de gestes d'image ou de chart qui ne tenaient pas. Reconnu à sa seule image (`rancher/mirrored-*`), un pod n'est un composant que si k3s ou RKE2 est prouvé dans le même cluster : RKE1 déploie les mêmes images. Le nom d'une release Helm vient de l'annotation de Helm : traefik était proposé en `helm upgrade traefik-kube-system`, une release qui n'existe pas. Là où le nom de la release différait de son label d'instance, le geste Helm change d'identifiant : une décision posée dessus (report, risque accepté) est à reposer.
