---
"argonis": patch
---

**Failles :** la version d'un binaire Go compilé sans version (issue 39) se lit sur tous les conteneurs et pods qui lancent son image, plus seulement sur le premier rencontré. Un conteneur épinglé par condensat seul n'efface plus le tag d'un autre conteneur de la même image, et le résultat ne dépend plus de l'ordre des conteneurs ; deux tags qui donnent deux versions différentes laissent la version non déterminée plutôt que d'en choisir une.
