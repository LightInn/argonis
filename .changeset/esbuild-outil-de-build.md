---
"argonis": patch
---

**Binaire Go d'esbuild dans les sites JS :** un binaire Go précompilé trouvé sous `node_modules` (esbuild, `@esbuild/linux-x64`, y compris dans le magasin de pnpm) est un outil de build livré par npm, pas un programme du projet. Ses failles de la bibliothèque standard de Go passent en bruit avec la raison « outil de build » (`tooling_location`), même liées et sur une cible exposée, et le geste devient « Mettre à jour esbuild (binaire Go précompilé, livré par npm) » au lieu d'un « Recompiler avec Go » sans objet sur un projet sans go.mod. Un exemplaire hors de `node_modules` garde la faille pertinente.
