---
"argonis": minor
---

Redémarrage nécessaire : quand une mise à jour installée n'est pas encore active, la page À faire le dit en un geste court. « Redémarrer la machine » quand elle attend un redémarrage (`/var/run/reboot-required` et les paquets qui l'ont demandé, ou un noyau installé plus récent que celui qui tourne, ce que Debian n'écrit pas), « Redémarrer nginx et ssh » quand des services tournent encore avec une bibliothèque remplacée (lu dans `/proc`, sans rien exécuter). Un geste du noyau, qui finit par un redémarrage, dit à la place les services qu'il relance. API : action `kind: "restart"` et champ `restart` (voir `docs/api.md`).
