---
"argonis": minor
---

**CI :** `argonis check` analyse un dossier de projet ou une image (`--image app.tar`, issue de `docker save`) sans serveur ni base persistante : même inventaire, correspondance OSV, KEV, EPSS, priorité et pertinence que le serveur. Il sort avec le code 3 quand une faille pertinente dépasse le seuil (`--min urgent|haute|moyenne`, `moyenne` par défaut ; `--kev` pour n'échouer que sur une faille exploitée ; `--exposed` pour un projet joignable d'Internet). Le bruit ne fait jamais échouer. Sorties : texte (les gestes à faire, pas une liste de CVE), `--format json` et `--format sarif` pour GitHub code scanning ; exemple de workflow dans `docs/exemples/github-actions.yml`.

**Export :** `argonis export --format csv|json` sort les failles pertinentes de la base (`--all` : tout, bruit et constats écartés compris). La page Failles propose le même export en un lien (`/failles/export`, qui accepte les filtres de la page). Dans le CSV, une cellule qui ressemblerait à une formule de tableur est neutralisée.
