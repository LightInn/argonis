---
"argonis": patch
---

Collecteur plus sobre en CPU : un rapprochement où rien n'a changé ne relit plus toutes les fiches de failles déjà rattachées (environ trois fois moins de CPU par tour). Il les relit toutes une fois après chaque mise à jour d'Argonis. Les unités systemd du collecteur et du secondaire se limitent à un cœur et cèdent davantage le processeur aux autres applications (`CPUWeight=10`) ; dans le chart, la limite CPU du collecteur passe de 2 à 1. Les budgets de performance mesurent maintenant le CPU et la mémoire des tours d'analyse, plus seulement le repos.
