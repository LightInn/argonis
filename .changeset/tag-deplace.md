---
"argonis": patch
---

Image au tag déplacé : quand une image plus récente a été téléchargée sous le tag de conteneurs qui tournent encore sur l'ancienne, Argonis ne propose plus « Retélécharger l'image sha256:… » mais « Redémarrer ces 12 bases : l'image à jour est déjà sur la machine ». La référence du lancement est relue (`Config.Image`), et un conteneur lancé par l'identifiant de son image a un geste « Identifier l'image de … », un par image (deux images différentes ne sont jamais réunies), qui nomme ses conteneurs : aucun titre de geste ne porte plus de condensat. API : champ `pulled` des actions.
