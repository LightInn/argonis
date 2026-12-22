---
"argonis": minor
---

Intrusions : une règle acceptée avec sa justification entre dans la référence et quitte la liste.

- Le signal d'une règle absolue (une clé SSH sur un compte de service, par exemple) s'accepte d'un bouton, justification obligatoire. Il sort alors des signaux et du badge de l'onglet, et se retrouve sous « éléments acceptés », avec qui, quand et pourquoi, et un bouton pour le retirer. Les règles déjà acceptées avant cette version suivent.
- L'acceptation tombe si l'élément change (options de la clé, commande forcée ou `restrict` retirés, contenu d'un fichier, gravité) ou s'il revient après avoir disparu. Le signal rouvert rappelle la justification et l'état d'avant.
- Le même élément signalé sur plusieurs machines se justifie en une fois.
- Le badge de l'onglet et le tiroir d'alertes ne comptent plus que les signaux ouverts ou en cours, comme la page.
- API : `accepted`, `accepted_at`, `decided_by` et `same_on` dans `GET /api/v1/intrusion`, `everywhere` dans le triage.
