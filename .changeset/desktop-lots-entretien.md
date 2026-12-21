---
"argonis-desktop": minor
---

Intrusions : la référence d'un serveur rempli se valide lot par lot, sur la page comme par le MCP. Un élément qui donne un accès (clé SSH, sudoers, compte) se relit et se valide seul ; tant qu'il en reste, `argonis_intrusion_validate` refuse de valider la machine entière sans `all=true`, et accepte un lot désigné par son nom (`lot`). La machine est surveillée dès le premier lot.

Plan d'action : les nouveaux gestes d'un serveur v0.17 s'affichent comme les autres. Argonis en retard, base sans sauvegarde trouvée (« Sauvegardée ailleurs » en un clic) et nœud de cluster sans Argonis sont de l'entretien, jamais comptés ni notifiés comme urgents. Un système en fin de support dit combien de failles n'auront plus de correctif, et la phrase d'attente le dit aussi.
