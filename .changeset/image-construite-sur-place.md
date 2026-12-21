---
"argonis": minor
---

Une image construite sur la machine (`docker compose` avec `build: .`, ou sans condensat de registre avec le magasin d'images historique de Docker) est maintenant « développée par vous » : la fiche de la cible dit « image construite sur cette machine », et les failles des dépendances de l'application sortent du bruit. **À la mise à jour, des gestes peuvent apparaître dans À faire** pour ces applications ; aucune alerte ne part au seuil par défaut (urgent), et au seuil haute ou moyenne elles partent groupées en un message. Une image d'éditeur chargée par `docker load` ou figée par `docker commit` se corrige sur sa fiche (« utilisé tel quel »).
