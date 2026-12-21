---
"argonis": minor
---

« Revérifier » sur chaque geste : après une mise à jour ou un redéploiement, Argonis relit les seules cibles du geste (un secondaire relit sa machine) sans attendre le prochain tour ni toucher aux autres cibles, puis la ligne dit « corrigé ✓ » ou « encore là », avec le nombre de failles restantes. Une cible qui n'a pas pu être relue (secondaire muet, machine introuvable, conteneur arrêté, image illisible, analyse en échec) est nommée avec la raison, « non revérifié » : rien n'est conclu sur elle, et « corrigé ✓ » n'apparaît que si toutes les cibles du geste ont été relues.
