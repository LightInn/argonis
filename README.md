<div align="center">

# Argonis

**Quelles failles touchent vraiment vos serveurs, vos conteneurs et vos clusters ? Et que faut-il corriger en premier ?**

[![CI](https://github.com/LightInn/argonis/actions/workflows/ci.yml/badge.svg)](https://github.com/LightInn/argonis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LightInn/argonis?sort=semver)](https://github.com/LightInn/argonis/releases)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)

[Documentation](docs/README.md) ·
[Kubernetes](docs/kubernetes.md) ·
[Alertes](docs/alertes.md) ·
[API](docs/api.md) ·
[Application desktop](desktop/README.md) ·
[Releases](https://github.com/LightInn/argonis/releases)

</div>

Argonis est un binaire Go qui inventorie ce qui tourne sur vos machines : l'hôte, les conteneurs Docker, les pods Kubernetes. Il rapproche chaque paquet des failles connues d'[OSV.dev](https://osv.dev), écarte le bruit en disant pourquoi, et range ce qui reste sous le geste qui le corrige : mettre à jour une image, monter une dépendance. Pas de base à installer, pas de compte externe : seuls les noms et versions de paquets quittent la machine.

![Constats triés par priorité](docs/images/priorite.png)

## Installer

Sur un serveur Linux (amd64 ou arm64, systemd), avec ou sans Coolify :

```sh
curl -fsSL https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo sh
```

Le script vérifie la release puis lance un assistant à choix : rôle, Coolify, accès au dashboard, alertes. La même commande met à jour. Cluster Kubernetes, Incus, Proxmox, installation sans question : voir [Installer](docs/installer.md).

## Les cinq premières minutes

1. **Ouvrir le dashboard.** Il n'écoute qu'en local : depuis votre poste, `ssh -L 8484:127.0.0.1:8484 votre-serveur`, puis `http://localhost:8484`. La première analyse a démarré seule à l'installation ; elle prend quelques minutes si beaucoup d'images tournent.
2. **Enregistrer votre passkey.** Sur le serveur, `sudo argonis passkey add` affiche un code valable 15 minutes. Collez-le sur la page `/connexion`, puis suivez le navigateur. Pour un domaine en HTTPS ou un VPN : [Sécurité de l'accès](docs/acces.md).
3. **Ajouter une autre machine.** Le principal doit accueillir les autres machines (`sudo argonis setup`, « Accueillir d'autres machines »). Dans **Réglages › Machines**, **Ajouter une machine** donne un jeton `argonis1.…`. Sur l'autre machine :

   ```sh
   curl -fsSL https://raw.githubusercontent.com/LightInn/argonis/main/install.sh | sudo sh -s -- secondaire --token argonis1.…
   ```

   Elle apparaît dans le dashboard sous une minute. Détails : [Plusieurs machines](docs/plusieurs-machines.md).
4. **Savoir où regarder.**
   - L'**Aperçu** dit quoi faire maintenant, geste par geste, avec la commande ; **À faire** donne le plan complet : [Traiter les failles](docs/failles.md).
   - Ses étapes de départ proposent le reste, une à la fois : une destination d'alerte, vos dépôts, le contrôle d'intrusion.
   - **Failles** liste le détail, **Projets** range par application ou par dossier, **Intrusions** dit si une machine a changé.
   - Les alertes ne partent que pour ce qu'on peut faire maintenant, au plus une fois par jour ; le rapport de la semaine arrive chaque lundi : [Alertes et rapport](docs/alertes.md).

## Documentation

Tout le reste est rangé par besoin dans [docs/](docs/README.md) :

- installer : [sur un serveur](docs/installer.md), [plusieurs machines](docs/plusieurs-machines.md), [Kubernetes et k3s](docs/kubernetes.md), [Incus et Proxmox](docs/incus-proxmox.md) ;
- utiliser : [traiter les failles](docs/failles.md), [alertes et rapport](docs/alertes.md), [dossiers et étiquettes](docs/dossiers.md), [dépôts privés et versions](docs/depots.md), [intrusions](docs/intrusions.md), [`argonis check` en CI](docs/ci.md), [assistant IA](docs/assistant-ia.md) ;
- régler : [sécurité de l'accès](docs/acces.md), [sécurité d'Argonis](docs/securite.md), [réglages](docs/reglages.md), [variables `ARGONIS_*`](docs/variables.md), [commandes](docs/commandes.md) ;
- contribuer : [développement](docs/developpement.md), [publier une version](docs/RELEASING.md), [CLAUDE.md](CLAUDE.md).
