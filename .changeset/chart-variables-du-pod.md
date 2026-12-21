---
"argonis": patch
---

Chart : chaque conteneur reçoit sa release Helm et son espace de noms (`ARGONIS_HELM_RELEASE`, `ARGONIS_POD_NAMESPACE`), pour des commandes `kubectl` et `helm` justes même avec une longue release. Avec l'Ingress, le chart donne au dashboard son adresse (`ARGONIS_DASHBOARD_URL`, en `https://` si `ingress.tls` est rempli) et croit le contrôleur d'Ingress (`ingress.trustedProxies`, par défaut le réseau des pods de k3s) : le dashboard se sait en HTTPS, les passkeys fonctionnent et les connexions sont limitées par l'adresse du visiteur, plus celle du contrôleur.
