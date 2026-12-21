---
"argonis": minor
---

**Exposition des pods Kubernetes (issue 36) :** un `NodePort`, un `LoadBalancer` ou un `hostPort` n'est plus « ouvert sur Internet » du seul fait d'exister. Argonis lit les adresses des nœuds, du répartiteur et les `externalIPs` qui publient le pod ; toutes privées (RFC 1918, ULA, CGNAT), le geste devient « Vérifier si MongoDB est joignable d'Internet… », pas urgent, ses étapes nomment les adresses lues, et les failles du pod perdent le bonus d'exposition (+10) et la raison « exposée ». Nœuds illisibles, nœuds d'un cloud, répartiteur nommé ou pod publié aussi par une Ingress : rien ne change. Le chart Helm gagne le droit de lister les nœuds.

**Décision « Pas exposée » :** sur la page d'une cible, ou en faux positif sur un geste « Fermer » / « Vérifier » (dashboard, API, `argonis_triage` du MCP), avec sa raison gardée dans l'historique. Les failles de la cible gardent leur statut mais perdent le bonus et la raison « exposée », et ses gestes d'exposition sortent des urgents. La décision tombe d'elle-même si un port s'ajoute ou qu'une adresse publique apparaît. API : `POST /api/v1/targets/exposure`, `not_exposed` sur les cibles, `false_positive` accepté sur une action `expose`, exposition `private_pod`.
