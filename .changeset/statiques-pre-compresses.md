---
"argonis": patch
---

Dashboard : les CSS, scripts et l'icône sont embarqués déjà compressés et servis tels quels, avec un ETag : le serveur ne les recompresse plus à chaque visite (environ 2,6 ms de CPU par page en moins), les navigateurs reçoivent 30 % de moins et revalident sans tout retélécharger.
