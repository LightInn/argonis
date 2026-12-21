---
"argonis": minor
---

Dans un pod (chart Helm), le dashboard et la CLI parlent Kubernetes. Argonis décide une fois où il tourne (service systemd, conteneur ou pod), en lisant dans le pod son espace de noms et sa release, et chaque conseil d'administration en dépend :

- page Accès : un Ingress avec TLS par les valeurs du chart, ou `kubectl port-forward` en local, au lieu de `/etc/argonis/argonis.env`, `systemctl`, Caddy et Traefik ;
- passkeys : `kubectl -n <espace> exec deploy/<release> -c web -- argonis passkey add`, sur la page de connexion, dans Accès et dans `argonis passkey add`, qui ne propose plus de tunnel SSH ;
- « Argonis en retard » donne la commande `helm upgrade` de la release réelle ;
- l'interrupteur « Installer automatiquement », sans effet dans un pod, est remplacé par ce qui met vraiment Argonis à jour (Flux ou `helm upgrade`) ;
- le jeton d'une machine et l'ajout de machines renvoient aux valeurs `secondaries.*` du chart ;
- « collecteur arrêté », `argonis status`, les messages d'erreur et les aides des réglages ne disent plus `sudo`, `journalctl` ni `/etc/argonis` ;
- `argonis setup`, `update` et `restart` disent ce qui en tient lieu.
