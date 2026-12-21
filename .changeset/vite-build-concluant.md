---
"argonis": patch
---

Un conteneur qui ne lance que le build de vite (`npm run watch` → `vite build --watch`, `vite build` puis nginx, `vite optimize`, `webpack --watch`) n'est plus pris pour un serveur de dev possible : les failles du serveur de dev y sont rangées « Pas de serveur de dev (vite build --watch). », et ses failles exploitées ne partent plus en alerte urgente.
