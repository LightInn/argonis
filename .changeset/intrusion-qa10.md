---
"argonis": patch
---

Intrusions : trois corrections.
- L'API refuse maintenant une liste vide dans `only`, `except` ou `keys` (400), et rien n'est validé. Avant, cette liste vide validait toute la référence relue. Pour valider toute la liste, on omet le champ.
- Un secondaire ne perd plus son contrôle d'intrusion jusqu'au lendemain. S'il redémarre pendant le passage, le contrôle est refait au démarrage ; si le principal est injoignable ou si le contrôle échoue, il est refait une heure plus tard, puis à intervalles qui doublent jusqu'à 16 h.
- Pour un compte de service avec un shell ou un mot de passe (postgres sur Debian), le remède verrouille le mot de passe sans faire expirer le compte. Le service, `sudo -u postgres` et `su postgres` depuis root continuent de marcher.
