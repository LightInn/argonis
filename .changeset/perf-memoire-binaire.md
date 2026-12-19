---
"argonis": patch
---

**Performance :** binaire 30 % plus léger (52 → 36 Mo) : seuls les extracteurs d'OSV-SCALIBR utilisés sont embarqués, plus ses détecteurs et enrichisseurs jamais appelés. Le dashboard tient deux fois moins de mémoire (251 → ~115 Mo pour 75 000 constats) : un constat partage les informations de sa cible, de sa faille et de son paquet au lieu de les recopier, et les dessins de la vue d'ensemble et des failles lisent les constats sans les copier (une page alloue 3 Mo au lieu de 107). La vue d'ensemble et le plan d'action sont calculés avec les constats, avant la première visite.
