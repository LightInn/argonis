---
"argonis": minor
---

**Pertinence** (issues 40 et 41) :
- Une dépendance npm dont tous les chemins partent d'une `devDependencies` du lockfile (npm, pnpm, yarn v1 et Berry) est rangée « dépendance de développement » sur toutes ses copies, celle de `node_modules` comprise, avec le chemin dans la raison (« via vitest > vite ») : la même faille de vite n'est plus « pertinente » sur une image et `dev_only` sur l'autre.
- Les failles du serveur de développement de `vite` et de `webpack-dev-server` sont « peu probables » sur un conteneur dont la commande de démarrage (celle du conteneur ou de l'image, scripts `npm`/`yarn`/`pnpm`/`bun` dépliés) finit par un serveur de production vérifié (`next start`, `nuxt start`, `strapi start`, `remix-serve`, sortie Nitro, nginx…) : « Pas de serveur de dev (strapi start), via @strapi/strapi > @vitejs/plugin-react > vite. » `node server.js`, une commande inconnue, un script shell ou `pm2` ne concluent rien.
- « Composant absent » vaut aussi pour une faille exploitée en vrai (KEV) : une faille de `sshd` sur une image Debian où seul `openssh-client` est installé n'est plus urgente. Une faille dont l'avis dit qu'elle ne se produit qu'avec musl est « non utilisée » sur une distribution glibc (Debian, Ubuntu, Red Hat…) ; une simple mention de musl ne suffit pas.
- Un constat sans correctif dont les seules raisons sont KEV ou EPSS, sans aucun fait de la cible qui le rende atteignable, est plafonné à « haute » au lieu de rester urgent sans fin.

**Décision groupée** : une case du formulaire de suivi, `group: true` sur `POST /api/v1/triage` et le paramètre `group` de l'outil MCP `argonis_triage` posent la même décision sur tous les constats de la faille sur ce paquet, toutes versions, dans le projet ; le formulaire dit combien portaient déjà une autre décision, remplacée. Quand Argonis range un constat hors d'atteinte sur un fait constaté, le formulaire pré-remplit la décision et sa justification, et l'API la donne dans `suggested`. L'API ajoute aussi `path` aux constats.

La première analyse après la mise à jour relit une fois toutes les images.
