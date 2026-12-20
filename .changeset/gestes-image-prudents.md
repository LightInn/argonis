---
"argonis": minor
---

Gestes d'image plus justes :
- montée prudente : une image monte d'abord dans sa série (`elasticsearch` 7.17.27 → 7.17.x, `postgres:18.6-alpine` → 18.x-alpine), la dernière série n'est dite que pour information (« dernière série : 9.6.0 »), et une série déjà à jour devient « Préparer le changement de série », sans commande ni version proposée (champs API `series`, `next_series`, `series_change`) ;
- un tag qui ne fixe que la majeure (`mariadb:11`, `redis:7.2`) suit sa série et se vérifie par condensat comme `latest`, et un tag de variante sans numéro (`s6`, `alpine`, `stable`…) n'affiche plus jamais « vous avez s6 » (champs API `floating`, `numbered`) ;
- une image construite sur la machine (sans registre) qu'utilise aussi une application construite depuis un dépôt (Coolify) est rangée avec ce dépôt : ses failles ne sont plus du bruit et vont à sa reconstruction ; sans dépôt voisin, le geste dit « image construite localement : la reconstruire » (champ API `local_build`) ;
- « Aucun dépôt connecté » n'est plus répété dans chaque geste : la page À faire le dit une fois en tête, avec le lien vers les réglages (`no_repo`), et les remarques générales des gestes sont un champ (`notes`) que la page dit une fois ;
- les noms venus des cibles sont protégés dans les commandes proposées, et un nom d'image invalide envoyé par un secondaire est refusé.
