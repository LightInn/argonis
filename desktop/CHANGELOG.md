# Changelog — Argonis Desktop

## [0.18.1] - 2026-12-23

### Corrections

- **Réglages :** toutes les lignes se comportent de la même façon, un clic ou Entrée ouvre à droite de quoi changer le réglage avec ce que fera chaque bouton, et la sélection multiple disparaît de cette vue.

## [0.18.0] - 2026-12-23

### Nouveautés

- **Interface :** Argonis Desktop est refait autour d'un seul tableau filtrable : six vues (À faire, Failles, Journal, Intrusions, Machines, Réglages), des presets composables et enregistrables, des colonnes réglables, un panneau de détail qui dit ce que fera chaque action, et des squelettes à la forme des données. Le paysage, le dock et le mode sobre disparaissent (« Réduire les animations » reprend ce dernier). Réponses du serveur plafonnées, textes venus du serveur nettoyés, mise à jour en HTTPS imposé, avec signature du flux quand une clé est configurée.

## [0.17.0] - 2026-12-22

### Nouveautés

- **Assistant IA (MCP) :** des réponses qui se lisent d'un trait, même sur une grande flotte. La vue d'ensemble compte les cibles et les liste par pages sur demande ; les constats réunissent les versions d'un même paquet et coupent les longues listes de CVE avec leur total ; un signal d'intrusion clos ne répète plus ses étapes. Dans Argonis Desktop, l'historique vient par cause et se filtre, et les réglages se lisent par section. Un correctif publié mais pas installé se lit `fix_available`, et un cluster Kubernetes sans nom porte celui de sa première machine.

## [0.16.1] - 2026-12-21

### Corrections

- Intrusions : un port nomme le programme qui l'écoute (serveur v0.21), « Programme : … » dans la liste à relire et « · programme … » dans un signal.

## [0.16.0] - 2026-12-21

### Nouveautés

- MCP : `argonis_actions` répond en forme compacte par défaut, une ligne par geste (titre, genre, urgence, cibles comptées, failles corrigées, décision), au lieu de tout le plan détaillé (205 000 caractères sur un parc de 96 gestes). Le détail d'un geste se demande par son identifiant (`ids`), tout le plan par `detail`. Suivi de la v0.20 : le geste `version` (version non déterminée) est de l'entretien, jamais urgent, et dit « 12 failles non évaluées, dont 3 exploitées ailleurs » ; une distribution k3s dont une version manque est un « geste non évalué » ; une machine secondaire jamais contrôlée dit pourquoi elle n'est pas vérifiée ; le MCP décrit le chemin d'une dépendance, la décision proposée, les nouvelles raisons de pertinence et la source des images reconstruites.
- Intrusions : une référence se valide en laissant des éléments de côté (serveur v0.20). Dans le desktop, chaque élément d'une liste ou d'un lot déplié a un interrupteur ; éteint, il n'est pas validé (« J'ai relu : valider 3, laisser 2 de côté », « Valider les 12 (2 de côté) ») et attend, en signalant s'il change. Le MCP `argonis_intrusion_validate` accepte `except` (tout sauf ces éléments) et `only` (exactement ceux-là), avec la même règle : liste montrée, accord obtenu, `pending_digest` ; un `except` qui laisse passer un accès à relire seul demande `all`. Un serveur plus ancien, qui validerait toute la liste, est sondé d'abord et ne reçoit rien.
- **MCP** : `argonis_triage` accepte `group` pour décider en une fois de tous les constats d'une faille sur un paquet dans un projet (serveur v0.20 et suivants ; un serveur plus ancien ne décide que le constat désigné, et l'outil le dit), et invite l'assistant à proposer la décision `suggested` qu'Argonis donne pour un constat hors d'atteinte.

### Corrections

- Une exposition supposée (port publié sur une machine sans adresse publique lue) se lit « exposé ? » dans la liste des failles et « EXPO 10 ? » dans le détail de la priorité.
- **MCP :** `argonis_triage` explique qu'un geste `expose` se dit `false_positive` (avec une note) quand Argonis croit à tort une cible joignable d'Internet (issue 36) ; il faut un serveur qui le prend en charge.

## [0.15.0] - 2026-12-21

### Nouveautés

- Desktop : un appareil limité à un dossier est montré comme un accès limité, jamais comme une panne. La vue d'ensemble dit « Cet accès ne voit que le dossier X » ; l'historique et les intrusions sont masqués et ne sont plus redemandés ; décider d'un geste n'est plus proposé ; un refus `forbidden` ne déconnecte pas. Le MCP le dit de même (`limited_to` dans `argonis_summary`, session gardée). Un signal d'intrusion haut ou critique ouvert prend le titre de la vue d'ensemble, avec « Voir le signal ». Un geste de dépendances range ses failles sous chaque paquet, avec sa version cible et le fichier à remplacer. Une source présente mais coupée par la configuration est dite « non lue » ; Coolify non relié n'entre plus dans la réserve. Un système en fin de support sans faille en attente dit que ses failles ne sont plus publiées. Une exposition à vérifier reste un geste à faire, comme dans le dashboard.

### Corrections

- Accès limité à un dossier : la fiche d'une faille que ce dossier n'a pas (404 depuis la v0.19) est dite « absente de ce que voit cet accès », sans conclure qu'elle n'existe pas, dans le desktop comme dans le MCP ; elle ne passe plus pour une erreur du serveur. Une faille inconnue d'un accès complet reste « inconnue de ce serveur ». Un fichier que le contrôle d'intrusion ne peut pas lire prend le titre de l'Aperçu comme le dashboard : « Un fichier que le contrôle ne peut pas lire sur srv-a ».

## [0.14.0] - 2026-12-21

### Nouveautés

- **Exposition : une seule vérité.** Le service d'un geste ne dit plus « écoute en public » sur une machine sans adresse publique. Il lit la joignabilité du serveur (`reach`) : « écoute en public » seulement ouvert sur Internet, « écoute sur toutes les interfaces (à vérifier) » sinon. Avec un serveur plus ancien, il retombe sur `public`. Le MCP le dit aussi à l'assistant.
  - **Ce qui n'a pas été lu est nommé :** les gestes « cibles non lues » et « source non lue » (Kubernetes refusé, socket absent, jeton Coolify révoqué, instances sans agent) sont de l'entretien, jamais urgents. L'Aperçu garde sa réserve (« Rien à corriger dans ce qui a été lu ») et nomme chaque source.
  - **Failles en attente :** avec un serveur v0.18, une faille qui attend aussi sur un système suivi n'est plus dite « sans correctif à jamais » (`waiting_followed`). Ubuntu passé sous Ubuntu Pro dit « sans correctif gratuit ».
  - **Intrusions :** le sous-titre compte les machines surveillées qui ont encore des éléments à relire et les références à valider. Le MCP décrit l'état `monitored`.

## [0.13.0] - 2026-12-21

### Nouveautés

- Intrusions : la référence d'un serveur rempli se valide lot par lot, sur la page comme par le MCP. Un élément qui donne un accès (clé SSH, sudoers, compte) se relit et se valide seul ; tant qu'il en reste, `argonis_intrusion_validate` refuse de valider la machine entière sans `all=true`, et accepte un lot désigné par son nom (`lot`). La machine est surveillée dès le premier lot.

  Plan d'action : les nouveaux gestes d'un serveur v0.17 s'affichent comme les autres. Argonis en retard, base sans sauvegarde trouvée (« Sauvegardée ailleurs » en un clic) et nœud de cluster sans Argonis sont de l'entretien, jamais comptés ni notifiés comme urgents. Un système en fin de support dit combien de failles n'auront plus de correctif, et la phrase d'attente le dit aussi.

### Corrections

- MCP : `argonis_intrusion_validate` accepte `keys` pour ne valider qu'un lot de `pending_lots` (ses clés et son digest). Le reste de la référence attend sans empêcher la surveillance du serveur.

## [0.12.0] - 2026-12-21

### Nouveautés

- Vue d'ensemble : un geste entier se décide (en cours, reporté, risque accepté avec sa raison, ou décision retirée) ; les gestes décidés sont rangés à part, avec leur raison, et reviennent d'eux-mêmes s'ils changent (« décision tombée » et pourquoi). Les gestes sans faille corrigée disent ce qu'ils font (accès à fermer ou à vérifier, réglage à corriger, redémarrage en attente) et n'offrent plus de lien vers des failles ; la commande qui vérifie après coup est donnée ; une reconstruction regroupée nomme ses projets, un réplica ses nœuds, k3s son cluster ; des mises à jour automatiques qui ne passent plus disent depuis quand, et des correctifs qu'elles installeront seules ne font pas de notification. Dans l'historique, une décision sur un geste montre son titre et sa raison au lieu d'une ligne vide. Le MCP décrit ces champs.

## [0.11.0] - 2026-12-21

### Nouveautés

- Notifications du système : une par geste urgent nouveau (jamais une par faille), discrètes la nuit ; un clic rouvre le geste (Linux ; macOS sans retour au clic). Réglage « Notifications » dans les réglages de l'application.

  Appairage : chaque échec dit quoi faire en une phrase (certificat changé, adresse introuvable, connexion refusée, délai, session refusée, erreur du serveur), le détail technique au survol ; un poste refusé ou révoqué se réappaire en un clic. Un certificat changé n'est plus présenté comme un serveur injoignable.

  Gestes : une migration de service (branche plus maintenue) dit « aucune faille connue » et ce qui aide à décider (fin de support, écoute en public) ; un changement de série se signale comme à préparer à part ; les remarques communes et l'absence de dépôt connecté sont dites une fois. Les failles montrent le paquet installé quand il diffère du paquet source. Le MCP renvoie aux gestes plutôt qu'aux listes de failles, et chaque outil d'écriture exige un accord explicite.

## [0.10.0] - 2026-12-20

### Nouveautés

- Intrusions : la référence à valider montre d'abord les éléments à regarder, les attendus repliés avec leur raison, un contrôle indisponible sur une machine se dit sans la rendre douteuse, et une machine qui a un signal ouvert n'est plus dite propre. Un plan d'action en erreur s'affiche avec son erreur au lieu de rester en attente, et un serveur ancien avec des failles urgentes marque l'urgence ailleurs. Le MCP relaie le classement de la référence et peut demander la liste des dépôts lisibles par le jeton GitHub ; ses descriptions sont raccourcies. Textes du détail d'une faille et des réglages allégés.

### Corrections

- Assistant (MCP) : le plan d'action lui dit de signaler une fois l'absence de dépôt connecté (`no_repo`) et les remarques générales (`notes`), et de présenter un changement de série comme un geste à préparer à part.

## [0.9.0] - 2026-12-20

### Nouveautés

- **Ce qu'il y a à faire, d'un regard :** le titre de la vue d'ensemble dit combien de gestes urgents sont à faire (ou qu'il n'y a rien d'urgent, ou rien à faire). Les gestes utiles viennent d'abord, les urgents dépliés, les autres repliés ; l'entretien (gestes qui ne corrigent que du bruit) est rangé à part et replié, et ce qui attend un correctif de l'éditeur tient en une phrase. La carte des cibles, la jauge et les paragraphes redondants quittent la vue d'ensemble.

  **Plusieurs serveurs :** chaque serveur dit ce qu'il demande (gestes urgents, injoignable, machine muette, à faire, rien) dans le menu des projets, sur la page Projets (titrée sur celui qui demande quelque chose, archipel coloré par geste) et en une ligne « Ailleurs » sur la vue d'ensemble ; une marque sur le bouton du projet signale une urgence ailleurs. Un serveur qui ne répond plus est dit injoignable même si son dernier résumé est en mémoire, un serveur trop ancien pour le plan d'action est « à voir » (ou compte ses failles urgentes), jamais « rien à faire ».

  **Autres pages :** Failles titre sur le nombre de failles (« 500+ » quand la liste est tronquée), Historique sur le bilan de la semaine (sans les tuiles de chiffres), Intrusions sur les signaux à examiner, placés avant les machines, et les machines propres tiennent en une ligne. L'appairage perd ses paragraphes (le détail passe au survol).

## [0.8.2] - 2026-12-20

### Corrections

- **Machines muettes :** la vue d'ensemble et le MCP donnent la raison signalée par un secondaire silencieux, ou ce que le principal en sait et quoi faire. Le MCP expose `relevant` sur chaque geste et présente l'entretien après les gestes qui vous concernent.

## [0.8.1] - 2026-12-19

### Corrections

- **Taille :** le faux serveur de la démo génère son certificat avec la bibliothèque cryptographique déjà utilisée pour TLS ; la seconde (ring) n'est plus embarquée.

## [0.8.0] - 2026-12-18

### Added
- **Réglages :** un **mode sobre** (Affichage → « Mode sobre », ou `ARGONIS_SOBER=1` au lancement) : ni paysage, ni animation, ni carte décorative, ni dock flottant. Les onglets reviennent, plats, dans la barre du haut ; chiffres, phrases et tableaux restent. Pour un poste d'entreprise qui veut une interface prévisible et discrète.
- **Navigation :** un dock en verre en bas de la fenêtre, avec les onglets, la recherche (Ctrl K) et les réglages.

### Changed
- **Apparence :** les couleurs suivent la bible de design Atlas (`docs/design/atlas.md`), en nuit : fond plus profond, bleu d'action plus clair, gravités recalées ; les cases de la carte prennent une rampe éteinte, le rouge critique y reste la seule couleur vive.
- **Vue d'ensemble :** le paysage est redessiné au grain de 1 px. Le ciel suit l'heure locale, une lanterne tramée par faille critique ouverte (24 au plus), des lucioles pendant une collecte, de la brume quand une machine se tait. Son infobulle dit ce qu'il montre.

### Fixed

## [0.7.0] - 2026-12-16

### Added
- **Historique :** un nouvel onglet, comme celui du dashboard : la frise des 30 derniers jours (failles traitées vers le haut, nouvelles vers le bas, à la couleur de la plus grave ; un clic ouvre le journal du jour), le bilan de la semaine, les failles à traiter, le délai médian de correction, puis le journal jour par jour (corrigées avec la version installée, apparues, cibles retirées, décisions et leur justification), filtrable par genre, période, cible et bruit. Demande un serveur Argonis récent.
- **Assistant IA :** l'outil `argonis_history` répond à « qu'est-ce qui a été corrigé cette semaine ? » ou « qu'est-ce qui est arrivé hier ? ».

### Changed

### Fixed

## [0.6.1] - 2026-12-16

### Added

### Changed
- **Logo :** celui du dashboard (trois carrés sur une grille 7-3-7) partout : barre de titre, icône de l'application, raccourcis du bureau et du menu.

### Fixed

## [0.6.0] - 2026-12-16

### Added

- **Assistant IA :** `argonis_settings_update` modifie les réglages du serveur (dépôts, jeton GitHub, fréquences…) et peut lancer le test du connecteur de dépôts. Le serveur valide avant d'écrire et un jeton n'est jamais renvoyé.

### Changed

### Fixed

## [0.5.0] - 2026-12-16

### Added
- **macOS :** Argonis s'installe comme une vraie application (`~/Applications/Argonis.app`, trouvable avec Spotlight et le Launchpad) et se met à jour tout seul sur Mac Apple Silicon. `argonis-desktop --install` installe sans fenêtre.
- **Intrusions :** un onglet (touche `3`, Projets passe en `4`) pour lire les contrôles d'intrusion du serveur : état de chaque machine (dernier passage, coût, contrôles impossibles), signaux du plus grave au moins grave, décision sur un signal (en cours, risque accepté, faux positif, avec justification) et validation de la référence d'une machine après relecture de ce qu'elle contient. Une machine n'est dite propre que si son dernier passage est complet, récent (moins de 36 h) et sans contrôle impossible. Demande un serveur Argonis récent.
- **Assistant IA :** `argonis_intrusion` lit l'état des contrôles (avec le motif quand une machine ne peut pas être dite propre), `argonis_intrusion_triage` enregistre une décision sur un signal et `argonis_intrusion_validate` valide la référence d'une machine, toujours avec l'accord de l'utilisateur. La validation exige le condensé de la liste relue : si un passage a ajouté un élément depuis, le serveur la refuse et l'assistant doit relire la liste avec vous.

### Changed

### Fixed

## [0.4.0] - 2026-12-16

### Added

### Changed
- **Vue d'ensemble :** un plan d'action, comme le dashboard, plutôt que des compteurs et des tableaux : chaque faille corrigeable est rangée sous le geste qui la corrige (mettre à jour un hôte, une image, une dépendance…), avec ce qu'il corrige, les étapes, la commande à copier et les liens. Les urgentes d'abord, puis par projet ; ce qui attend un correctif de l'éditeur est seulement compté. La carte colore chaque cible selon ce qu'il y a à y faire. Demande un serveur Argonis récent.
- **Failles :** seules les failles pertinentes sont listées par défaut ; le bruit (code jamais exécuté, outil de build…) a son filtre « Bruit ». La bande des failles est retirée.
- **Assistant IA :** l'outil `argonis_actions` donne le plan d'action à l'assistant, qui commence par lui.

### Fixed

## [0.3.0] - 2026-12-16

### Added
- **Mises à jour :** les mises à jour automatiques fonctionnent : l'application les cherche directement dans les releases GitHub d'Argonis (toutes les 30 minutes), sans service intermédiaire.

### Changed

### Fixed

## [0.2.0] - 2026-12-16

### Added
- **Assistant IA :** serveur MCP local. Réglages → Assistant IA → « Brancher Claude » (ou `argonis-desktop mcp install`) l'inscrit auprès de Claude Code et de Claude Desktop ; dans une session, « utilise le MCP d'Argonis » suffit. L'assistant lit les synthèses, failles, cibles, fiches, remédiations, la veille et les réglages des serveurs appairés, et peut enregistrer une décision de suivi prise avec vous (demande un serveur Argonis récent).

### Changed

### Fixed

## [0.1.0] - 2026-12-16

### Added
- **Projets :** chaque cluster Argonis appairé est un projet que l'on peut renommer. La page « Projets » (touche 3) montre l'état de chacun (critiques, hautes, urgences, dernière analyse) sans l'ouvrir ; les projets non ouverts se mettent à jour en arrière-plan.
- **Application :** thème sombre « Atlas » (polices Geist) : surfaces plates et nettes, graphiques en *metasquares*, des carrés aux angles vifs qui fusionnent par un pont tramé quand ils ont quelque chose en commun. Pas de barre latérale : trois onglets en haut (Vue d'ensemble, Failles, Projets ; touches 1, 2, 3), palette de commandes (Ctrl+K), notifications et animations (réductibles dans les réglages). Le thème est décrit dans `docs/theme-atlas.md`.
- **Vue d'ensemble :** un paysage de nuit en pixel art, avec une lanterne par faille critique (désactivable dans les réglages), et la carte des cibles : une île par machine, une case par cible de la couleur de sa pire faille, parcourable aux flèches.
- **Failles :** la bande des failles au-dessus du tableau (une colonne par faille, hauteur = priorité, un bloc par paquet) ; le détail d'une faille décompose sa priorité (CVSS, KEV, EPSS, exposition, criticité).
- **Appairage :** ce poste et le serveur se rapprochent quand le lien est lu ; l'empreinte du certificat s'affiche en motif, pour la comparer d'un coup d'œil.
- **Fenêtre :** la barre de titre est intégrée à l'en-tête (marque, projet ouvert et son menu, onglets, recherche, réglages, boutons de fenêtre), déplaçable et redimensionnable par les bords.
- **Logo :** un corbeau anguleux à l'œil rouge.
- **Mises à jour :** les versions publiées se mettent à jour d'elles-mêmes (téléchargement vérifié, installation d'un clic), avec une page de réglages pour les couper.
- **Installation :** Argonis peut s'installer sur le poste (raccourci du menu, icône, ligne dans la liste des applications Windows) et se désinstaller avec `--uninstall`.
- **Failles :** tableau trié et filtrable (priorité, gravité, application, correctif, exploitées), panneau de détail redimensionnable.
- **Réglages :** fréquence d'actualisation, animations réduites, mises à jour, installation.

### Changed
- **Vue d'ensemble :** compteurs cliquables par gravité, bandeau des urgences, machines et applications en tableaux adaptés à la largeur de la fenêtre.

### Fixed
- **Application :** les réglages sont écrits d'un bloc et survivent à un fichier abîmé ; un plantage laisse `crash.log` dans le dossier de configuration.

[0.8.0]: https://github.com/LightInn/argonis/compare/desktop-v0.7.0...desktop-v0.8.0
[0.7.0]: https://github.com/LightInn/argonis/compare/desktop-v0.6.1...desktop-v0.7.0
[0.6.1]: https://github.com/LightInn/argonis/compare/desktop-v0.6.0...desktop-v0.6.1
[0.6.0]: https://github.com/LightInn/argonis/compare/desktop-v0.5.0...desktop-v0.6.0
[0.5.0]: https://github.com/LightInn/argonis/compare/desktop-v0.4.0...desktop-v0.5.0
[0.4.0]: https://github.com/LightInn/argonis/compare/desktop-v0.3.0...desktop-v0.4.0
[0.3.0]: https://github.com/LightInn/argonis/compare/desktop-v0.2.0...desktop-v0.3.0
[0.2.0]: https://github.com/LightInn/argonis/compare/desktop-v0.1.0...desktop-v0.2.0
[0.1.0]: https://github.com/LightInn/argonis/releases/tag/desktop-v0.1.0
