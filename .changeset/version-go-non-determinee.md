---
"argonis": minor
---

**Failles :** un binaire Go compilé sans version (« (devel) ») n'est plus comparé comme une version très ancienne (issue 39). Argonis lit sa vraie version sur l'image qui le livre (étiquette OCI `org.opencontainers.image.version`, sinon le tag : `grafana/grafana:14.5.1`) ; sans elle, ses failles sont masquées avec la raison « version non déterminée », à vérifier, jamais urgentes ni alertées (code `version_unknown` dans l'API).
