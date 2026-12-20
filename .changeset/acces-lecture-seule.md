---
"argonis": minor
---

Accès en lecture seule : pour montrer l'état du parc à un collègue, Réglages › Accès crée un code d'invitation (ou `sudo argonis passkey add --lecture`) avec lequel il enregistre sa propre passkey. Il voit les failles, les machines, l'historique et les intrusions, sans les réglages, la page Accès ni les formulaires de suivi ; le serveur refuse toute écriture, route par route, et toute route future tant qu'elle n'est pas ouverte à la lecture. Un bandeau le lui dit, avec un bouton de déconnexion. Une passkey de lecture ne coupe jamais le mot de passe du propriétaire, et la révoquer retire l'accès.
