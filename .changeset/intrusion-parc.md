---
"argonis": minor
---

**Intrusions, instances Incus :** le journal de systemd d'un conteneur est lu depuis l'hôte (ses fichiers, ouverts sans suivre aucun lien, passés au journalctl de l'hôte ; rien n'est exécuté dans l'instance) : une instance Debian 12 sans auth.log n'est plus « non vérifiée » à chaque passage. Une machine virtuelle ou un stockage invisible de l'hôte garde le contrôle « impossible », et la page dit, à côté de « non vérifiée », lequel et pourquoi en une ligne. Un groupe personnel qui a d'autres membres que son compte est à regarder.
