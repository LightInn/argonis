---
"argonis": minor
---

**Intrusions, instances Incus :** le journal de systemd d'un conteneur est lu depuis l'hôte (ses fichiers, ouverts sans suivre aucun lien, passés au journalctl de l'hôte ; rien n'est exécuté dans l'instance) : une instance Debian 12 sans auth.log n'est plus « non vérifiée » à chaque passage. Une machine virtuelle ou un stockage invisible de l'hôte garde le contrôle « impossible », et la page dit, à côté de « non vérifiée », lequel et pourquoi en une ligne. Un groupe personnel qui a d'autres membres que son compte est à regarder.

**Mise en route d'un serveur neuf :** la page dit « N éléments attendus, M à regarder », range ce qui est à relire du plus important au moins important (comptes, droits d'administration, clés, connexions, ports, fichiers, groupes) et regroupe les lignes semblables : sur une Debian 12 neuve, 21 éléments se relisent en 9 lignes, les 98 attendus restent repliés et un seul bouton valide. Les raisons disent ce que donne un groupe et qui écrit d'ordinaire un fichier qu'aucun paquet n'a livré (pam-auth-update, cloud-init). Une base de démonstration se crée avec `go run ./tools/intrusion-demo <chemin.db>`.

**Parc :** la page Intrusions résume le parc en tête (« 3 machines saines, 1 à regarder, 1 non vérifiée »), chaque machine comptée une fois et jamais saine sans un contrôle complet et récent. Quand plusieurs références attendent, elles se relisent ensemble : ce que plusieurs machines ont à l'identique (même élément, même contenu) n'apparaît qu'une fois avec la liste des machines, ce qui est propre à l'une est listé sous son nom, et un seul bouton les valide toutes (toutes ou aucune si une liste a changé). L'API ajoute `state` par machine, `fleet`, `shared_pending` et la validation de plusieurs machines (`nodes`).
