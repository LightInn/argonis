---
"argonis": patch
---

Incus et Proxmox : le geste d'une instance commence par un instantané daté (`incus snapshot create`, `pct snapshot`), en tête de la commande à copier, et finit par la commande qui y revient (`incus snapshot restore`, `pct rollback`). Rien ne change pour un hôte physique ni un conteneur Docker.
