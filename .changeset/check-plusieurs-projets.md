---
"argonis": minor
---

**`argonis check`, plusieurs projets :** `argonis check apps/api apps/web` (ou `apps/*/`) analyse chaque projet d'un même dépôt à part, avec son nom, son `.argonis-ignore` et son verdict, et échoue si l'un d'eux dépasse le seuil. Le texte finit par un bilan, le JSON devient une liste de résultats, le SARIF reste un seul envoi dont les emplacements disent le projet. Un projet sans paquet n'empêche pas les autres. Nouvel exemple GitLab CI prêt à copier (`docs/exemples/gitlab-ci.yml` : version épinglée vérifiée par `SHA256SUMS`, rapport JSON en artefact), et l'exemple GitHub Actions dit comment analyser plusieurs projets.
