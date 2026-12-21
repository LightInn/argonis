---
"argonis": patch
---

`argonis restart` et `argonis update` vérifient que le dashboard a ouvert sa base, et pas seulement que son service tourne : une base qui ne s'ouvre pas (droits, dossier) est signalée avec sa cause, une base tenue par la mise à niveau du collecteur est attendue jusqu'à trois minutes sans arrêter le collecteur. `argonis status` marque en échec un dashboard qui attend sa base ou n'y accède pas.
