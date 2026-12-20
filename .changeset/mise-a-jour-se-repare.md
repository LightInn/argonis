---
"argonis": patch
---

**Mise à jour :** `argonis update` et `argonis restart` vérifient que chaque service tient après son redémarrage. Un dashboard qui ne repart pas pendant que le collecteur occupe la base est relancé dans le bon ordre, sans intervention ; sinon la commande dit quel service ne tient pas et quel journal lire.
