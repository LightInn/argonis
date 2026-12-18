---
"argonis": minor
---

**Secondaires :** l'inventaire part par lots (la machine apparaît tout de suite, chaque lot reçu est acquis) et un tour en échec est signalé au principal, qui en affiche la raison. Depuis la section Machines du dashboard, chaque secondaire se scanne, se redémarre et se met à jour sans SSH (`ARGONIS_REMOTE_CONTROL=false` pour couper). Nouvelle commande `argonis restart` et bouton Redémarrer dans les réglages ; un service qui tourne encore sur un binaire remplacé est signalé.
