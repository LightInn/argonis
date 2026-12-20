---
"argonis": minor
---

Réglages › Accès dit quand le dashboard est joignable en clair : HTTP simple depuis Internet ou un réseau privé, ou écoute sur toutes les interfaces. Elle donne une marche à suivre en trois lignes pour un tunnel SSH, pour Caddy et pour le proxy de Coolify (configuration Traefik prête à coller). La page de connexion avertit avant qu'un mot de passe soit tapé en clair. `argonis setup` propose un troisième accès, « derrière un proxy HTTPS avec un domaine », qui règle l'écoute (127.0.0.1, ou l'adresse de l'hôte dans Docker pour Coolify), l'adresse du dashboard et les proxys de confiance. L'option réseau en HTTP se dit déconseillée, et la ligne de connexion par mot de passe ne parle plus de secours quand il n'y en a pas.
