---
"argonis": patch
---

Les commandes qui écrivent dans la base (`argonis token`, `node revoke`, `device`, `passkey add`, `settings`, `notify test`…) ne restent plus muettes quand le collecteur la tient, par exemple pendant sa mise à niveau de la base après une mise à jour : elles disent en une phrase ce qu'elles attendent, réessaient, et renoncent au bout de 2 min avec une explication, au lieu d'attendre plusieurs minutes en silence.
