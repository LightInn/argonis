---
"argonis": patch
---

**À faire :** la commande d'un geste d'instance Incus ou Proxmox prend l'instantané sans groupement `{ …; }`, que fish 4.0 (celui de Debian 13) refuse : elle se colle telle quelle dans sh, bash, zsh et fish. Une migration de fin de support sur plusieurs instances prend chaque instantané à part.
