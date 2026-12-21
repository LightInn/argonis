---
"argonis": patch
---

**Binaire Go d'esbuild dans les sites JS :** un binaire Go précompilé trouvé sous `node_modules` vient tout compilé de l'éditeur du paquet npm qui le livre : son geste devient « Mettre à jour esbuild (binaire Go précompilé, livré par npm) » (`npm update …`) au lieu d'un « Recompiler avec Go » sans objet sur un projet sans go.mod. Pour les outils de build vérifiés un à un (esbuild, `@esbuild/linux-x64`, `esbuild-linux-64`, lefthook, y compris dans le magasin de pnpm), ses failles de la bibliothèque standard de Go passent aussi en bruit avec la raison « outil de build » (`tooling_location`), même liées et sur une cible exposée. Les autres binaires Go livrés par npm (cloudflared en tunnel, par exemple) gardent leurs failles pertinentes, et un exemplaire hors de `node_modules` aussi.
