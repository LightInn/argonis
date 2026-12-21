---
"argonis": minor
---

Un nœud de cluster sans Argonis est nommé : un nœud serveur k3s envoie la liste des nœuds de son cluster, et le principal dit lesquels ne sont lus par personne (« Cluster prod : 3 nœuds, 2 envoient ; worker-3 n'a pas d'Argonis : ses pods ne sont pas vus »), dans la vue de flotte et par un geste d'entretien qui donne la commande d'ajout d'un secondaire.
