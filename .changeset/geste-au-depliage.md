---
"argonis": patch
---

Dashboard : sur Aperçu et À faire, le détail d'un geste se charge à son dépliage au lieu d'être rendu d'avance pour tous (À faire d'un parc de 600 cibles : 672 Ko → 69 Ko, 7,8 → 2,8 Mo alloués). Le détail déplié commence par la commande ; Revérifier, les failles et Décider tiennent sur une ligne discrète, et les cibles déjà nommées par la ligne ne sont plus répétées. Les pages gardées en cache se compressent avec un compresseur réutilisé.
Un pli chargé à l'ouverture (détail d'un geste, cibles d'un groupe de Projets) dont la requête échoue le dit au lieu de rester sur « Chargement… ».
