---
"argonis": patch
---

Intrusions sur un cluster k3s dans des VM Incus : les ports en écoute d'une VM se lisent. L'API de fichiers de l'agent Incus rend `/proc` vide ; Argonis lance donc `cat /proc/net/tcp` (et `tcp6`, `udp`, `udp6`) dans la VM par son agent (`incus exec`, sans shell, sortie relue puis effacée), la seule commande lancée dans une VM. Ce qu'Argonis ne peut pas contrôler n'est plus jamais une alerte rouge par nœud : un contrôle indisponible de la même façon sur plusieurs machines se dit une fois, avec les mots du contrôle (et non plus « aucun journal » pour des ports). Un cluster lu depuis un pod (chart Helm) a une ligne calme qui nomme ses nœuds non contrôlés et dit comment les contrôler. `docs/intrusions.md` gagne la section « Un cluster k3s dans des VM, Argonis dans le cluster ».
