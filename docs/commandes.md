# Commandes

`argonis help` affiche ce résumé. Les commandes qui lisent la base ou la configuration (`token`, `node`, `device`, `passkey`, `settings`, `notify`, `export`, `mcp`, `status`) chargent d'elles-mêmes `/etc/argonis/*.env` : lancez-les avec `sudo`.

## Installation et entretien

```sh
sudo argonis setup              # assistant d'installation (principal ou secondaire), aussi pour reconfigurer
sudo argonis setup --dry-run    # mêmes questions, rien n'est modifié
sudo argonis setup --yes        # sans question : garde la configuration existante
sudo argonis update             # dernière release, vérifiée, puis redémarrage des services
argonis update --check          # dit seulement s'il y a une version plus récente
sudo argonis update --version v0.3.0
sudo argonis restart            # redémarre les services Argonis de cette machine
sudo argonis status             # une ligne par service : en marche, version, dernière analyse, base
argonis version
```

## Principal

```sh
argonis collect                 # le collecteur (service argonis-collector)
argonis serve                   # dashboard et réception des secondaires (service argonis-web)
sudo argonis scan               # une analyse complète immédiate, résumé dans le terminal
sudo argonis token [--ttl 1h]   # jeton pour ajouter des machines
sudo argonis node list          # machines, dernier envoi, version
sudo argonis node revoke <nom>  # révoque une machine
sudo argonis device pair        # QR code d'appairage dans le terminal
sudo argonis device list        # appareils appairés
sudo argonis device approve <id>
sudo argonis device revoke <id>
sudo argonis passkey add        # code à usage unique pour enregistrer une passkey du dashboard
sudo argonis passkey add --lecture   # même chose, pour un collègue en lecture seule
sudo argonis passkey list       # passkeys du dashboard
sudo argonis passkey revoke <id>     # révoque une passkey et ferme ses sessions
sudo argonis passkey sessions [--close <id> | --close-all]
sudo argonis settings repair    # met de côté des réglages enregistrés illisibles
sudo argonis settings export --secrets --output reglages.json
sudo argonis settings import [--dry-run] reglages.json
sudo argonis notify test        # message de test vers chaque destination d'alerte
argonis mcp                     # serveur MCP en lecture seule (stdin/stdout)
```

Détails : [Plusieurs machines](plusieurs-machines.md), [Sécurité de l'accès](acces.md), [Réglages](reglages.md), [Assistant IA](assistant-ia.md).

## Export et CI

```sh
sudo argonis export --format csv     # les failles pertinentes en CSV (ou json ; --all : tout ; --sep ';' pour Excel)
sudo argonis export --format md --dossier client-a   # l'état du dossier en Markdown, à coller dans un ticket (décisions, corrigé depuis --depuis)
argonis check .                      # analyse le projet, sans serveur ; code 3 si une faille bloque
argonis check --image app.tar --min haute --format sarif --output argonis.sarif
```

Toutes les options de `check` et `export` : [CI et export](ci.md).

## Dépôts

```sh
argonis bump check ~/gitops --notes       # liste les mises à jour, avec les notes de version
argonis bump apply ~/gitops --pr          # applique patch, minor et other (tags flottants…) et ouvre la demande de fusion GitHub
argonis bump apply ~/gitops --types major
```

Détails : [Dépôts et versions](depots.md).

## Secondaire

```sh
sudo argonis secondary join --token argonis1.… [--join https://vps1:8485] [--name vps2]
argonis secondary run           # le service argonis-secondary
sudo argonis secondary status   # vérifie le lien : principal joignable, certificat, machine reconnue
sudo argonis scan               # envoie un inventaire au principal tout de suite
```

## Journaux

```sh
journalctl -u argonis-collector -f
journalctl -u argonis-web -f
journalctl -u argonis-secondary -f   # sur un secondaire
journalctl -u argonis-update         # une mise à jour lancée depuis le dashboard
journalctl -u argonis-restart        # un redémarrage lancé depuis le dashboard
```
