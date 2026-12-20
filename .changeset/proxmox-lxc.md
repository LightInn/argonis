---
"argonis": minor
---

**Nœud Proxmox VE :** avec un jeton d'API en lecture seule (réglage `connectors.proxmox_token` ou `ARGONIS_PROXMOX_TOKEN`), le collecteur inventorie chaque conteneur LXC démarré du nœud par son système de fichiers, comme une machine à part, et dit pour chaque VM démarrée d'y installer un secondaire. Plusieurs sources de machines (Incus et Proxmox) ne s'oublient plus l'une l'autre.
