---
"argonis": patch
---

Un conteneur qui lance vraiment le serveur de développement d'un paquet (`npm run dev` → `vite --host 0.0.0.0`, `vite preview`, `webpack serve`) garde ses failles pertinentes, KEV comprises, même quand le paquet est une `devDependencies` : la raison « Le conteneur lance le serveur de dev (…) » remplace « Dépendance de développement ». Dans le doute (commande inconnue, `strapi develop`, `node server.js` sur un vite direct), une faille exploitée en vrai de ce serveur n'est plus jamais cachée comme dépendance de développement.

Une alerte pour une faille sans score CVSS (avis Debian, paquet malveillant) titre avec la priorité d'Argonis ramenée sur 10 (`ARGONIS [7.6/10]`) au lieu de `[?/10]`.
