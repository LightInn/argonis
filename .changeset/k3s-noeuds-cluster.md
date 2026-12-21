---
"argonis": minor
---

Nœuds k3s : la machine d'un nœud porte le nom de son cluster (Projets, fiche, API `cluster`) et la règle de dossier `cluster:` la range avec ses pods. k3s devient un service de l'hôte : version lue dans le binaire, fin de support de sa branche de Kubernetes, failles du NIST (`k3s:k3s` ; la révision `+k3sN` est gardée et comparée, 1.27.15+k3s1 < 1.27.15+k3s2) ; sa mise à jour est un seul geste par cluster, depuis le nœud le plus en retard.
