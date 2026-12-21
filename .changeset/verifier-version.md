---
"argonis": minor
---

**Argonis en retard, même sans installation automatique :** le collecteur lit la dernière version publiée là où `argonis update` n'est pas permis (Kubernetes, `ARGONIS_SELF_UPDATE=false`), une fois par jour, à la même source et avec la même vérification que la mise à jour, sans rien envoyer ; hors ligne, il échoue sans bruit. Le geste « Argonis en retard » paraît donc aussi là, et dit comment monter cette installation : `helm upgrade` du chart (ou Flux), ou l'outil qui l'a déployée. Nouveau réglage **Vérifier s'il existe une version plus récente** (`ARGONIS_VERSION_CHECK`, actif par défaut) pour couper cette lecture. « et 1 autres » devient « et 1 autre » dans les étapes du geste.
