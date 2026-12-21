---
"argonis": patch
---

Agents k3s et chart Helm : un pod dont le chart n'a pas pu lire l'image (absente du registre, importée à la main dans containerd, registre privé sans `rbac.pullSecrets`), ou pas encore, reste à l'agent qui la lit par containerd, avec ses failles. Le pod passe au chart au premier envoi de l'agent qui suit sa lecture.
