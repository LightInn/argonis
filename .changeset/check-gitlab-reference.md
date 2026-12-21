---
"argonis": minor
---

`argonis check` pour GitLab et les dépôts déjà endettés : `--format codequality` écrit le rapport Code Quality de GitLab (toutes éditions), où la merge request montre les failles nouvelles et résolues, et l'exemple GitLab CI le publie. `--write-baseline fichier` écrit la référence des failles connues (JSON trié, à commiter) ; `--baseline fichier` n'échoue ensuite que sur les failles qui n'y sont pas, liste les connues « à résorber » et dit celles qui ont disparu (JSON `known`, `baseline_resolved` ; SARIF `baselineState`).
