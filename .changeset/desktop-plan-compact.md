---
"argonis-desktop": minor
---

MCP : `argonis_actions` répond en forme compacte par défaut, une ligne par geste (titre, genre, urgence, cibles comptées, failles corrigées, décision), au lieu de tout le plan détaillé (205 000 caractères sur un parc de 96 gestes). Le détail d'un geste se demande par son identifiant (`ids`), tout le plan par `detail`. Suivi de la v0.20 : le geste `version` (version non déterminée) est de l'entretien, jamais urgent, et dit « 12 failles non évaluées, dont 3 exploitées ailleurs » ; une distribution k3s dont une version manque est un « geste non évalué » ; une machine secondaire jamais contrôlée dit pourquoi elle n'est pas vérifiée ; le MCP décrit le chemin d'une dépendance, la décision proposée, les nouvelles raisons de pertinence et la source des images reconstruites.
