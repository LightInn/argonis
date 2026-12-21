---
"argonis": patch
---

Incus et Proxmox : le geste d'une instance commence par un instantané daté du jour, en tête de la commande à copier (`incus snapshot create`, `pct snapshot`), gardé s'il est déjà pris : un second geste le même jour ne bute pas sur son nom. La dernière étape dit comment y revenir, seulement si le geste a mal tourné (`incus snapshot restore`, `pct rollback --start 1`), sinon comment le supprimer. Rien ne change pour un hôte physique ni un conteneur Docker.
