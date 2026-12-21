---
"argonis": minor
---

**Organisation entière sur GitLab et Forgejo :** `gitlab:groupe/*` (sous-groupes compris) et `forgejo:organisation/*` suivent tous les dépôts non archivés d'un groupe ou d'une organisation de la forge des réglages, comme `github:organisation/*`, y compris les dépôts créés ensuite (relus toutes les 30 min) ; un compte personnel se lit aussi. Dans Réglages › Connecteurs, chaque organisation du jeton se suit entière d'un clic (« Suivre toute l'organisation »). Un dépôt de sous-groupe porte son chemin sous le groupe (`prod-deploy` pour `groupe/prod/deploy`) : deux sous-groupes peuvent avoir un dépôt de même nom ; un nom déjà pris par un autre dépôt est signalé au lieu d'être perdu.
