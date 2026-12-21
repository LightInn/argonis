---
"argonis": patch
---

**Exposition « à vérifier » : plus de bonus d'exposition.** Sur une machine sans adresse publique, un service qui écoute sur toutes les interfaces n'est plus compté comme exposé. Ses failles n'ont plus les 10 points de priorité de l'exposition, donc une faille exploitée de Redis ou de PostgreSQL ne passe plus en urgent et ne part plus en alerte #VULN parce que son port est ouvert sur un réseau privé. L'étiquette `exposition:internet` rend l'exposition. Les ports publiés des conteneurs ne changent pas. API : `exposed` faux pour ces constats.

La fiche de la machine dit la même chose que le geste « Vérifier si PostgreSQL est joignable d'Internet » : « 2 écoutent sur toutes les interfaces (à vérifier) » au lieu de « 2 ouverts sur Internet », et « écoute sur toutes les interfaces (à vérifier) : 5432 » au lieu de « écoute en public : 5432 ». Le filtre d'À faire s'appelle « bases joignables d'Internet, à vérifier » quand aucune base n'est prouvée ouverte. Ces mots viennent d'une seule fonction. API : `reach` (`internet`, `check`, `local`) sur chaque service et sur le service d'un geste, et `internet` et `to_check` dans `services_summary` (ajoutés).
