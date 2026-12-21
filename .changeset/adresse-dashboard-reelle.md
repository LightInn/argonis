---
"argonis": patch
---

`argonis passkey add` affiche l'adresse réelle du dashboard : celle réglée (réglage ou `ARGONIS_DASHBOARD_URL`), avec son schéma, et non plus un `https://` forcé. Pour une adresse en clair, une adresse IP ou une écoute locale, il donne aussi la commande du tunnel SSH et l'adresse locale où enregistrer la passkey. La carte d'installation propose un domaine en HTTPS déjà connu (celui d'une passkey) plutôt que l'adresse IP de la requête. Elle accepte toujours une adresse `http://`, mais dit qu'elle est en clair.
