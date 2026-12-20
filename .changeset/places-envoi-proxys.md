---
"argonis": patch
---

Ports publics, suite de la relecture : la réception des secondaires réserve une place avant de lire un inventaire (deux en même temps, un par machine, 429 au-delà), si bien qu'un nom de machine connu ne suffit plus à faire lire des gigaoctets au dashboard. Quand la table des échecs de connexion déborde, les adresses nouvelles partagent le compteur de leur réseau (/24, /48) et non plus un compteur unique qu'un seul /48 suffisait à bloquer. Nouveau réglage ARGONIS_TRUSTED_PROXIES : les proxys inverses d'un réseau Docker ou local ne sont plus limités à 64 connexions, et leur X-Forwarded-For donne l'adresse du visiteur.
