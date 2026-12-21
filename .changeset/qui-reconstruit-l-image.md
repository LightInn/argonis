---
"argonis": minor
---

**À faire :** un geste qui reconstruit vos images (reconstruction, système en fin de support) dit, pour chaque image, d'où elle est construite et l'équipe qui la porte. Le dépôt vient de l'étiquette OCI `org.opencontainers.image.source` de l'image (et son commit de `org.opencontainers.image.revision`), à défaut de Coolify ; c'est un lien. Sur plusieurs dossiers, le geste se lit dossier par dossier. Quand le dépôt est connecté, la ligne `FROM` de son Dockerfile à monter rejoint le geste, avec la PR qu'Argonis sait ouvrir. Une image sans étiquette le dit en une ligne, qui propose de l'ajouter au build ; un dépôt non connecté aussi. L'alerte du geste et le rapport d'un dossier reprennent « À reconstruire par vous : dépôt … ». API : `builds[]` sur les actions `rebuild` et `os_eol`. Les étiquettes se lisent à l'inventaire de l'image : la première analyse après la mise à jour relit une fois toutes les images.
