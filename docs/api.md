# Argonis : API d'appairage et de lecture (v1)

## Transport
- Listener dédié `ARGONIS_API_LISTEN` (port 8486 par défaut), servi par le processus sans privilèges.
- TLS 1.3 uniquement. Certificat auto-signé du principal, épinglé par son empreinte SHA-256 du DER (64 hexa minuscules). Le client refuse tout autre certificat.

## Appairage
QR code / lien : `argonis://pair?v=1&url=<url https encodée>&pin=<64 hexa>&code=<base64url, usage unique, 10 min>&name=<nom de l'instance encodé>`

`POST /api/v1/pair` `{code, device_name, recipient}`
- `recipient` : clé publique age générée sur l'appareil. Hybride post-quantique `age1pq1…` de préférence (filippo.io/age ≥ 1.4 côté Go). `age1…` X25519 est accepté, mais le dashboard le signale comme non post-quantique.
- Réponse 200 : `{device_id, verification, status:"pending"}`
- `verification` : 6 chiffres = (8 premiers octets de SHA-256("argonis-pair-v1\n" + code + "\n" + recipient), en big-endian) mod 1 000 000, sur 6 chiffres avec les zéros en tête. Le champ JSON est déjà mis en forme comme affiché : 3 chiffres, une espace, 3 chiffres ("123 456"), sur l'appareil comme dans le dashboard. Exemple de référence : code "code", recipient "age1pq1abc" donnent "126 481" ; l'humain compare, puis confirme ou refuse dans le dashboard.

`GET /api/v1/pair/{device_id}` → `{status}` parmi pending | approved | rejected | revoked

## Session (défi age)
`POST /api/v1/session/challenge` `{device_id}` → `{challenge_id, ciphertext}`
- `ciphertext` : base64 standard d'un fichier age binaire chiffré pour le recipient de l'appareil. Clair : 32 octets aléatoires. Valable 2 min, usage unique.
- 403 si l'appareil n'est pas approuvé ou s'il est révoqué.

`POST /api/v1/session` `{device_id, challenge_id, response}` (response : base64 des 32 octets) → `{token, expires_at}`
- Session de 15 min. En-tête `Authorization: Bearer <token>`.

`DELETE /api/v1/session` : déconnexion.

`DELETE /api/v1/pair/{device_id}` (Bearer) : l'appareil se révoque lui-même (« Oublier ce serveur »). Un appareil ne peut révoquer que lui-même.

## Lecture seule (synthèses uniquement, jamais les inventaires bruts ni les secrets)
`GET /api/v1/summary` → `{instance, generated_at, counts{critical,high,medium,low,unknown,fixable}, urgent, exploited, dismissed, last_scan{kind,status,finished_at,message}, nodes[{name,role,last_seen,silent,revoked,version,targets}], targets[{id,node,kind,name,image,state,public_ports[],packages,counts{…},coolify{name,kind,project,fqdn,git}}]}`

`GET /api/v1/findings?target=&severity=&q=&fixable=1&kev=1&priority=&dismissed=1&limit=` → `{findings[{target_id,node,target_name,coolify_name,coolify_project,ecosystem,package,version,vuln_id,cves[],summary,severity,score,fixed,first_seen,priority,priority_level,kev,ransomware,epss,exposed,status,status_note,postponed_until,criticality}]}`

Les constats sont triés par priorité décroissante. `priority` (0 à 100) = gravité CVSS × 4 + 30 si la faille est dans le catalogue KEV de la CISA + jusqu'à 20 selon EPSS (plein à 50 %) + 10 si la cible est exposée (port publié hors boucle locale ou domaine Coolify). `priority_level` : `urgent` (≥ 70), `haute` (≥ 50), `moyenne` (≥ 30), `basse`. Le filtre `priority` garde ce niveau et les plus pressants ; `epss` vaut 0 quand le score est inconnu. Champs ajoutés en v0.2, les clients plus anciens peuvent les ignorer.

Suivi (v0.2, décidé dans le dashboard, lu seulement par l'API) : `status` vaut `open`, `in_progress`, `postponed` (avec `postponed_until`), `accepted` (risque accepté) ou `false_positive`, avec `status_note` comme justification. Par défaut la liste et les compteurs excluent les constats écartés (faux positifs, risques acceptés, reports pas encore échus) ; `dismissed=1` ne renvoie qu'eux. `criticality` (`critique`, `normale`, `faible`) est la criticité manuelle de la cible : +10 ou -15 de priorité.

`GET /api/v1/vulns/{id}` → `{id,summary,details,severity,score,cves[],published,modified,references[],findings[…]}`

## Conventions
- Dates en RFC3339 UTC.
- Erreurs : `{error, code}`. `error` est un texte en français pour l'humain, `code` une valeur stable pour le programme :

| code | HTTP | sens |
| --- | --- | --- |
| `invalid_request` | 400 | requête illisible ou champ invalide |
| `invalid_code` | 403 | code d'appairage faux, expiré ou déjà utilisé |
| `pending` | 403 | appareil en attente de confirmation |
| `rejected` | 403 | appairage refusé dans le dashboard |
| `revoked` | 403 | appareil révoqué |
| `expired` | 401 | défi expiré, déjà utilisé ou réponse fausse : redemander un défi |
| `unauthorized` | 401 | Bearer absent, inconnu ou expiré : refaire le défi |
| `not_found` | 404 | appareil ou faille inconnus |
| `rate_limited` | 429 | plus de 30 requêtes non authentifiées par minute et par adresse (`Retry-After: 60`) |
| `internal` | 500 | erreur du serveur |
- Des champs seront ajoutés (kev, epss, priority, status, criticality) : ignorer les champs inconnus.
- Sévérités : CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN.

## Côté serveur
- Activer : `ARGONIS_API_LISTEN=0.0.0.0:8486` ; `ARGONIS_API_URL` donne l'adresse mise dans le QR code (sinon déduite de `ARGONIS_PUBLIC_URL`).
- Appairer : bouton « Appairer un appareil » du dashboard, ou `sudo argonis device pair` (QR code dans le terminal). Confirmer : dashboard, ou `argonis device approve <id>`.
- Révoquer : dashboard, `argonis device revoke <id>`, ou l'appareil lui-même.
