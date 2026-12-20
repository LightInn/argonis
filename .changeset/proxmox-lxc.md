---
"argonis": minor
---

**Nœud Proxmox VE :** avec un jeton d'API en lecture seule (réglage `connectors.proxmox_token` ou `ARGONIS_PROXMOX_TOKEN`), le collecteur inventorie chaque conteneur LXC démarré du nœud par son système de fichiers, comme une machine à part, et dit en un seul avertissement dans quelles VM démarrées installer un secondaire (exclusions : `connectors.proxmox_ignore`). Plusieurs sources de machines (Incus et Proxmox) ne s'oublient plus l'une l'autre.
