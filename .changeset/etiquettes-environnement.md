---
"argonis": minor
---

**Étiquettes d'environnement :** `env:prod` relève la criticité d'une cible (+10 de priorité), `env:test` l'abaisse (−15) ; une criticité choisie à la main (critique ou faible) l'emporte, et la page de la cible dit d'où vient celle appliquée. Projets propose ces étiquettes d'après les noms qui disent l'environnement (espace de noms, projet, machine : `boutique-prod`, `shop-staging`, `preprod`…), à accepter d'un clic. **Filtre par étiquette**, comme par dossier : `?etiquette=env:prod` (un clic sur une étiquette dans Projets) restreint le dashboard et se combine avec le dossier (une étiquette que plus aucune cible ne porte le dit, comme un dossier disparu ; Historique et Intrusions disent qu'ils l'ignorent) ; `label` pour l'API et le MCP, `--etiquette` pour `argonis export`.
