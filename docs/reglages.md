# Réglages

Presque tout se règle depuis le dashboard ou l'application desktop, sans redémarrer. Les variables d'environnement donnent les valeurs par défaut ([Variables d'environnement](variables.md)) ; un réglage enregistré dans la base les remplace, et chaque champ dit d'où vient sa valeur.

## Les onglets

| Onglet | Ce qu'on y règle |
| --- | --- |
| **Alertes** | destinations, seuil, adresse des liens, message d'essai, rapport de la semaine, seuil des alertes d'intrusion ([Alertes et rapport](alertes.md)) |
| **Machines** | machines, appareils, ajout d'une machine ([Plusieurs machines](plusieurs-machines.md)) |
| **Dossiers** | règles de dossiers et d'étiquettes, chacune avec les cibles qu'elle range à sa place dans la liste, et celles déjà rangées ailleurs ([Dossiers et étiquettes](dossiers.md)) |
| **Accès** | passkeys, sessions, journal des accès, invitation en lecture seule, déconnexion ([Sécurité de l'accès](acces.md)) |
| **Connecteurs** | Coolify (et son redéploiement, avec son journal), Proxmox, dépôts et forges, OSV, KEV, EPSS, NVD, fins de support, suivis Debian et Ubuntu, flux de veille, et leur état ([Dépôts et versions](depots.md)) |
| **Analyses** | fréquences, images développées par vous, commandes de mise à jour des machines, contrôle d'intrusion |
| **Apparence** | mode sobre |
| **Version d'Argonis** | installation automatique, redémarrage, journal des changements |

Le collecteur relit les réglages toutes les 10 secondes : aucun redémarrage. Les secrets (adresses d'alerte, jetons) ne sont jamais réaffichés, ni dans le dashboard ni dans l'API. Un champ secret laissé vide reste inchangé, et « valeur du serveur » revient à l'environnement. Les destinations d'alerte et les flux de veille enregistrés **s'ajoutent** à ceux de l'environnement.

Restent réservés à l'environnement : le mot de passe du dashboard et son secours, l'écoute réseau, le socket Docker et les certificats.

**Mode sobre** (`ARGONIS_SOBER`, réglage « Apparence › Mode sobre (noir et blanc) », ou pour un seul navigateur ⌘K « Mode sobre ») : il retire le paysage, les animations, l'effet de verre et les graphiques décoratifs. Chaque graphique utile est remplacé par sa phrase, les chiffres et tableaux restent, la navigation devient une barre plate en haut de page.

## Sauvegarder les réglages

Pour installer un second serveur à l'identique : **Réglages › Version d'Argonis › Télécharger les réglages**, puis « Restaurer » sur l'autre serveur. Le fichier ne contient pas les secrets (jetons, destinations d'alerte) : ils y sont seulement nommés, et ceux du serveur qui restaure sont gardés. Pour les emporter aussi, chiffrés par [age](https://age-encryption.org) :

```sh
sudo argonis settings export --secrets --output reglages.json   # affiche une seule fois la clé AGE-SECRET-KEY-…
sudo argonis settings import reglages.json                      # sur le second serveur : la clé est demandée, sans écho
```

- `--recipient age1…` chiffre pour vos propres clés age plutôt qu'une clé créée pour l'occasion (répétable).
- `--key-file` ou `ARGONIS_SETTINGS_KEY` donnent la clé sans terminal, et `import --dry-run` dit ce qui changerait.
- La restauration remplace les réglages enregistrés : un réglage absent de la sauvegarde revient à la valeur de l'environnement (règles des dossiers comprises), et le message le nomme.
- Les dossiers choisis cible par cible sur la page Projets ne sont pas des réglages : ils ne sont pas dans la sauvegarde.
- Une valeur que le dashboard refuserait fait refuser toute la sauvegarde. Des réglages enregistrés illisibles se réparent d'abord (`sudo argonis settings repair`).
- L'adresse du dashboard (`alerts.dashboard_url`) est restaurée telle quelle : corrigez-la si le second serveur en a une autre.
