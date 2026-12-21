---
"argonis": patch
---

**k3s :** sans les données de fin de support (hors ligne, `ARGONIS_EOL_URL=off`), le geste de k3s n'affirme plus que k3s est « déjà à la dernière version publiée de sa branche » : il dit qu'Argonis ne la connaît pas. La fiche d'une machine qui porte des composants du cluster (coredns, traefik…) montre le geste de k3s ou de RKE2 de ce cluster, même quand la machine n'est pas reconnue comme nœud. « La branche 1.30 n'est plus maintenue (plus maintenu depuis juin 2025) » devient « n'est plus maintenue depuis juin 2025 », pour tous les services.
