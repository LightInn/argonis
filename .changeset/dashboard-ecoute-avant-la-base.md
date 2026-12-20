---
"argonis": patch
---

Le dashboard écoute dès son lancement, même quand le collecteur tient la base pour une mise à niveau : plus de « connexion impossible » pendant vingt secondes après une mise à jour. Tant que la base n'est pas ouverte, `/healthz` répond (état « ouverture ») et toute page est une page d'attente qui se recharge seule. Si l'ouverture échoue (droits, dossier absent), la page en donne la cause et le dashboard réessaie seul, sans boucler en redémarrages. `argonis status` affiche « base en cours d'ouverture ».
