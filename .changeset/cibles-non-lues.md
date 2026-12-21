---
"argonis": minor
---

Ce qu'Argonis n'a pas pu lire ne passe plus pour sain. Une image qui ne s'analyse pas (accès refusé, image absente du registre, trop lourde, délai dépassé, limite de téléchargements, registre injoignable) n'avait aucune faille connue, et l'Aperçu pouvait dire « rien à faire ».
- **Un geste d'entretien « cibles non lues »** par registre et par cause, avec la marche à suivre et la commande. Exemple : « 3 images de harbor.exemple.fr non analysées : accès refusé » propose un compte robot en lecture, `registries.yaml` de k3s ou `rbac.pullSecrets`.
- **L'Aperçu dit « N cibles non lues »** à côté de son verdict, et ne dit plus « rien à faire » ni « rien d'urgent » tant qu'une cible n'a pas été lue. Le rapport de la semaine non plus : « Rien à corriger dans ce qui a été lu : 3 cibles non lues ».
- **Les causes sont reconnues** aussi dans les messages des secondaires plus anciens.
- **API** : nouvelle action `kind: "unread"`, avec son champ `unread` (cause, registre, images, message).
