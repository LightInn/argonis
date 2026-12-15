# Changelog

Les changements d'Argonis Desktop visibles par la personne qui l'utilise. Format
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions [SemVer](https://semver.org/lang/fr/).
**Chaque changement visible ajoute une ligne sous `## [Unreleased]` dans la même fusion** (voir
[docs/RELEASING.md](docs/RELEASING.md)).

## [Unreleased]

### Added
- **Projets :** chaque cluster Argonis appairé est un projet que l'on peut renommer. La page « Tous les projets » (touche 4) montre l'état de chacun (critiques, hautes, urgences, dernière analyse) sans l'ouvrir ; les projets non ouverts se mettent à jour en arrière-plan.
- **Application :** nouvelle interface sombre « cappuccino » aux surfaces de céramique marbrée, rondes et un peu gélatineuses : elles se fondent entre elles et avec le curseur comme des métaballs. Rail de navigation (repliable), palette de commandes (Ctrl+K), notifications et animations (réductibles dans les réglages).
- **Fenêtre :** la barre de titre est intégrée à l'en-tête (marque, serveur ouvert, session chiffrée, mise à jour, boutons de fenêtre ronds), déplaçable et redimensionnable par les bords, coins arrondis.
- **Logo :** un corbeau anguleux à l'œil rouge.
- **Mises à jour :** les versions publiées se mettent à jour d'elles-mêmes (téléchargement vérifié, installation d'un clic), avec une page de réglages pour les couper.
- **Installation :** Argonis peut s'installer sur le poste (raccourci du menu, icône, ligne dans la liste des applications Windows) et se désinstaller avec `--uninstall`.
- **Failles :** tableau trié et filtrable (priorité, gravité, application, correctif, exploitées), panneau de détail redimensionnable.
- **Réglages :** fréquence d'actualisation, animations réduites, mises à jour, installation.

### Changed
- **Vue d'ensemble :** compteurs cliquables par gravité, bandeau des urgences, machines et applications en tableaux adaptés à la largeur de la fenêtre.

### Fixed
- **Application :** les réglages sont écrits d'un bloc et survivent à un fichier abîmé ; un plantage laisse `crash.log` dans le dossier de configuration.

[Unreleased]: https://github.com/LightInn/argonis/commits/main/desktop
