---
"argonis": patch
---

Réception des secondaires : une place de lecture d'inventaire est comptée par machine et adresse, et une seule par adresse, si bien que connaître le nom d'une machine ne suffit plus à bloquer ses envois. Un corps envoyé au compte-gouttes rend sa place au bout de 2 min ; l'attente d'une place dure 3 min. Un envoi coupé par cette échéance est rapporté au secondaire comme reçu trop lentement (HTTP 408), et non plus comme trop gros.
