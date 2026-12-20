---
"argonis": patch
---

Connexion : des réglages enregistrés illisibles n'enferment plus dehors le propriétaire qui n'a aucune passkey, car son mot de passe reste accepté. Avec une passkey, la connexion par mot de passe reste fermée. `/connexion` en donne alors la cause et la réparation (`sudo argonis settings repair`, qui met le contenu illisible de côté dans un fichier) au lieu d'une erreur 500. Sous 127.0.0.1, la page dit d'ouvrir `http://localhost:<port>` (et non plus https://localhost). « Gardée en secours par ARGONIS_PASSWORD_FALLBACK » n'apparaît plus que lorsque ce réglage garde vraiment le mot de passe. Les pages qui demandent une connexion ne restent plus dans le cache du navigateur : après déconnexion, Retour ne les réaffiche plus.
