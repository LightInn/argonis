---
"argonis": patch
---

Exposition à vérifier : une cible qui publie un port sans qu'aucune adresse publique ne soit lue (pod publié sur des adresses privées avec le chart seul, conteneur Docker sur une machine privée) garde le bonus d'exposition, mais ses failles ne l'affirment plus joignable. La raison `exposed` devient une hypothèse (« Peut être joignable de l'extérieur : port publié, aucune adresse publique lue, à vérifier »), cohérente avec le geste « Vérifier ». Le dashboard montre « exposée ? ». L'API et le webhook générique ajoutent `exposure_unsure`.
