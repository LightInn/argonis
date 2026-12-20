---
"argonis": minor
---

**API :** `POST /api/v1/settings/report` sans aucune destination est refusé comme dans le dashboard (409, code `no_destination`) au lieu d'être accepté puis d'échouer au tour du collecteur.

**Rapport de la semaine :** dix lignes au plus, lisibles sur un téléphone. Le verdict d'abord (« Rien à faire », ou les gestes urgents et le reste compté), trois gestes urgents nommés, ce qui a été corrigé, une ligne sur ce qui a changé sur les machines (muettes et depuis quand, non vérifiées, signaux d'intrusion, machines ajoutées), puis ce qui attend l'éditeur.

**Dépôts privés sans documentation :** l'onglet Connecteurs donne, pour GitHub comme pour une forge GitLab ou Forgejo (Gitea, Codeberg), les droits minimaux du jeton et un bouton vers sa page de création, pré-remplie sur GitHub et GitLab. Dès que le jeton est collé, la liste des dépôts qu'il voit se lit et se coche ; une erreur dit quoi corriger (jeton refusé ou expiré, droit manquant, dépôt introuvable, forge injoignable). Nouveaux réglages `connectors.forge`, `connectors.forge_url`, `connectors.forge_token` (`ARGONIS_FORGE`, `ARGONIS_FORGE_URL`, `ARGONIS_FORGE_TOKEN`) : les dépôts de la forge sont listés, clonés et testés comme ceux de GitHub, sans le suivi des PR de Renovate.

**Première installation guidée :** l'assistant pose moins de questions (sur une machine sans Coolify, avec un dashboard local et Discord : 6 au lieu de 10). Le nom de la machine reprend le nom d'hôte sans demander, la question Coolify n'est posée que s'il tourne sur la machine, le seuil des alertes reste « urgent », et secondaires et application desktop tiennent en une question, « non » par défaut. La suite se fait dans le dashboard : la vue d'ensemble d'une installation neuve propose, une étape à la fois, ce qui manque encore (destination d'alerte avec un message d'essai, adresse du dashboard devinée, dépôts, contrôle d'intrusion). Chaque étape se fait sur sa carte, se passe d'un clic et disparaît une fois faite.

**Sauvegarde des réglages :** `argonis settings export` et `argonis settings import` (ou Paramètres → Version d'Argonis : « Télécharger les réglages », « Restaurer ») pour installer un second serveur à l'identique. Les secrets ne sortent que chiffrés par age (`--secrets` : clé créée pour l'occasion et affichée une fois, ou `--recipient age1…`), et sinon seulement nommés ; ceux du serveur qui restaure sont gardés. `--dry-run` dit ce qui changerait.
