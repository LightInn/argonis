---
"argonis": patch
---

Dashboard : la page Projets et l'en-tête de la page d'une cible disent « exposée ? » quand l'exposition n'est que supposée (port publié, aucune adresse publique lue), comme la page Failles. Une cible qui publie un port sans être exposée (déclarée interne, décidée « pas exposée », pod sur des adresses privées) n'y est plus dite « exposée » : « ports publiés ».
