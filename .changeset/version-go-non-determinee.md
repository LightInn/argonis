---
"argonis": minor
---

**Failles :** un binaire Go compilé sans version (« (devel) ») n'est plus comparé comme une version très ancienne (issue 39). Argonis lit sa vraie version sur l'image qui le livre (étiquette OCI `org.opencontainers.image.version`, sinon le tag : `grafana/grafana:14.5.1`) ; sans elle, ses failles sont masquées avec la raison « version non déterminée », jamais urgentes ni alertées (code `version_unknown` dans l'API), et un geste d'entretien par image le dit dans À faire et sur la fiche : « Grafana : version non déterminée, 12 failles non évaluées dont 3 exploitées ailleurs », avec la parade (étiquettes `org.opencontainers.image.version` et `.source` au build, ou image nommée comme le logiciel sous un tag de version).
