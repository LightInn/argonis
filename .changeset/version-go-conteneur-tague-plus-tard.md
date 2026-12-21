---
"argonis": patch
---

**Failles :** une image déjà analysée dont le binaire Go est resté en version non déterminée (issue 39) reprend sa version dès qu'un conteneur la lance plus tard sous un tag de version, ou sous le nom du logiciel qui rend lisible son étiquette `org.opencontainers.image.version`, sans nouvelle analyse de l'image. Les tags locaux d'une image Docker comptent aussi : un conteneur lancé par condensat seul prend la version d'un tag de son image.
