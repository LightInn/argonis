---
"argonis": patch
---

Instances Incus et conteneurs Proxmox : leurs gestes de redémarrage se lancent depuis l'hôte, comme leurs mises à jour (`incus restart`, `pct reboot`, `incus exec`/`pct exec … systemctl restart`). Un conteneur LXC tourne sur le noyau de son hôte : il n'a pas de geste du noyau, et ses paquets du noyau se mettent à jour avec les autres, sans redémarrage. Les signaux de redémarrage de l'hôte ne sont pas prêtés à ses invités.
