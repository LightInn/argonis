---
"argonis": patch
---

**Sauvegarde de PostgreSQL : plus de faux « sauvegardée » sur Debian et Ubuntu.** Les minuteurs modèles livrés par postgresql-common (`pg_dump@.timer`, `pg_basebackup@.timer`) comptaient comme une sauvegarde, même jamais activés. Seul un minuteur activé (`systemctl enable`) et non masqué (`systemctl mask`) compte désormais ; une instance activée (`pg_dump@15-main.timer`) se lit dans son modèle. Le geste « Sauvegarder PostgreSQL » paraît donc quand aucune sauvegarde n'est programmée.
