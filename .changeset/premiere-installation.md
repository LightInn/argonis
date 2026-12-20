---
"argonis": minor
---

**API :** `POST /api/v1/settings/report` sans aucune destination est refusé comme dans le dashboard (409, code `no_destination`) au lieu d'être accepté puis d'échouer au tour du collecteur.

**Rapport de la semaine :** dix lignes au plus, lisibles sur un téléphone. Le verdict d'abord (« Rien à faire », ou les gestes urgents et le reste compté), trois gestes urgents nommés, ce qui a été corrigé, une ligne sur ce qui a changé sur les machines (muettes et depuis quand, non vérifiées, signaux d'intrusion, machines ajoutées), puis ce qui attend l'éditeur.

**Dépôts privés sans documentation :** l'onglet Connecteurs donne, pour GitHub comme pour une forge GitLab ou Forgejo (Gitea, Codeberg), les droits minimaux du jeton et un bouton vers sa page de création, pré-remplie sur GitHub et GitLab. Dès que le jeton est collé, la liste des dépôts qu'il voit se lit et se coche ; une erreur dit quoi corriger (jeton refusé ou expiré, droit manquant, dépôt introuvable, forge injoignable). Nouveaux réglages `connectors.forge`, `connectors.forge_url`, `connectors.forge_token` (`ARGONIS_FORGE`, `ARGONIS_FORGE_URL`, `ARGONIS_FORGE_TOKEN`) : les dépôts de la forge sont listés, clonés et testés comme ceux de GitHub, sans le suivi des PR de Renovate.
