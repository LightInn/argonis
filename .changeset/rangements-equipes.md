---
"argonis": minor
---

Rangements proposés : « un dossier par préfixe d'espace de noms » range une équipe et ses espaces ensemble (`paiement=namespace:paiement-*` : cinq équipes de deux espaces font cinq dossiers, pas dix, et un nouvel espace de l'équipe y entre sans règle de plus ; `paiement-prod` et `paiement-staging` font aussi l'équipe `paiement`), et « Étiqueter l'environnement » lit aussi le nom du cluster (`env:prod=cluster:prod`, `env:test=cluster:preprod`).
