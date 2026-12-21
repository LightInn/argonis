---
"argonis": minor
---

Gestes Kubernetes : ils disent quel objet changer (release Helm, HelmRelease Flux, application Argo CD, Kustomization Flux ou manifeste) plutôt que l'image seule. Avec un seul objet, le titre le nomme ; avec plusieurs, chacun a son « Où » et sa commande (API : `actions[].places[]`). Un manifeste dont la version suivante est inconnue reçoit `kubectl set image … :<nouveau tag>` au lieu d'un `rollout restart` sans effet ou d'un tag vide `''`.
