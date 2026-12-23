# Argonis Desktop

Application de bureau (Linux, Windows, macOS) pour consulter et suivre un principal Argonis sans
passer par le dashboard web. Chaque vue est **un tableau que l'on filtre** : mêmes colonnes,
mêmes filtres, même panneau de détail partout.

| Vue | La question à laquelle elle répond | Une ligne = |
| --- | --- | --- |
| À faire | Que faire maintenant ? | un geste du plan d'action |
| Failles | Qu'est-ce qui est vulnérable, et où ? | un constat |
| Journal | Qu'est-ce qui a changé ? | un évènement |
| Intrusions | Se passe-t-il quelque chose d'anormal ? | un signal ou un accès à relire |
| Machines | Tout est-il surveillé ? | une cible |
| Réglages | Comment se comporte ce poste ? | un réglage ou un serveur appairé |

- Le titre d'une vue est la réponse (« 2 gestes urgents à faire »).
- Les onglets au-dessus d'un tableau sont des **presets** : un filtre et un tri. Toute combinaison
  (règles reliées par ET ou OU, groupes imbriqués) s'enregistre comme preset sur ce poste.
- Les colonnes se trient, se réordonnent, se redimensionnent, se masquent et s'épinglent.
- Cliquer une ligne ouvre son détail à droite. Chaque action y dit ce qu'elle fera avant le clic.

Elle lit des **synthèses**, jamais les inventaires bruts ni les secrets. Elle n'écrit que le suivi
(décisions, triage des signaux, validation des accès attendus). Le contrat de l'API est dans
[`docs/api.md`](../docs/api.md).

## Installer

Les binaires sont publiés à chaque tag `desktop-v*` dans les
[releases](https://github.com/LightInn/argonis/releases) :

- **Linux** : `argonis-desktop_<version>_linux_amd64.tar.gz`, puis lancer `argonis-desktop` ;
- **Windows** : `argonis-desktop_<version>_windows_amd64.zip`, puis lancer `argonis-desktop.exe`.

Au premier lancement d'une version publiée, Argonis propose de **s'installer sur le poste**
(menu des applications, icône, et ligne dans la liste des applications de Windows) ; la même
action est dans *Réglages → Sur ce poste*. `argonis-desktop --uninstall` le retire (réglages et
serveurs appairés sont gardés).

Une version publiée **se met à jour toute seule** : elle cherche une version plus récente,
la télécharge (HTTPS, taille et SHA-256 vérifiés, signature vérifiée quand la release est signée)
et propose « Installer et relancer » dans un bandeau. Elle se coupe dans *Réglages*. Les compilations locales (`-dev`) ne cherchent rien.

Pour essayer sans serveur : `argonis-desktop --demo` démarre un faux principal local avec
des données d'exemple (identifiants `DEMO-…` fictifs) et confirme l'appairage tout seul.

Raccourcis : `Ctrl+K` chercher ou agir, `/` chercher dans le tableau, `1` à `6` les vues,
`↑` `↓` parcourir, `Entrée` ouvrir, `Espace` sélectionner, `Échap` fermer, `Ctrl+R` ou `F5`
actualiser. (`Cmd` au lieu de `Ctrl` sous macOS.)

## Développer

```bash
cargo run -p argonis-desktop -- --demo           # l'application avec un faux serveur
cargo test --profile fast                        # tests (profil rapide)
cargo clippy --all-targets -- -D warnings
ARGONIS_PAGE=findings cargo run -p argonis-desktop -- --screenshot /tmp/failles.png
```

Structure, dans `src/` : `table/` (moteur de filtres, de tri et de dispositions, sans interface),
`views/` (chaque vue décrite comme un tableau), `ui/` (grille, filtres, panneau, bouton flottant,
trame), `app/` (état, travaux de fond, cadre), `platform/` (mises à jour, installation),
`common/` (réglages, version, dates, textes, QR). Thème : [docs/theme-atlas.md](docs/theme-atlas.md).
Publier : [docs/RELEASING.md](docs/RELEASING.md).

## Appairer un serveur

1. Sur le principal, activer l'API (`ARGONIS_API_LISTEN=0.0.0.0:8486`), puis cliquer sur
   « Appairer un appareil » dans le dashboard, ou lancer `sudo argonis device pair`.
2. Dans l'application : **coller une capture d'écran du QR code** (Impr. écran, ou Win+Maj+S
   sous Windows), ouvrir une image du QR, ou coller le lien `argonis://pair?…` affiché dessous.
3. L'application affiche un code à 6 chiffres. Vérifier que le dashboard affiche le même,
   puis **confirmer** l'appareil dans le dashboard (ou `argonis device approve <id>`).

« Oublier ce serveur » révoque le poste côté serveur et efface sa clé locale. Le dashboard
peut aussi révoquer un poste à tout moment.

## Assistant IA (MCP)

Argonis Desktop embarque un serveur MCP local : un assistant (Claude Code, Claude Desktop) lit
les synthèses, les failles, les fiches et les options de remédiation des serveurs appairés, et
peut enregistrer une décision de suivi (en cours, report, risque accepté, faux positif) prise avec
vous. Il passe par les appairages de l'application : rien à configurer, aucun port ouvert.

- **Réglages → Assistant IA → Brancher Claude**, ou `argonis-desktop mcp install` : l'inscrit
  auprès de Claude Code (toutes les sessions) et de Claude Desktop s'il est installé.
- Puis, dans n'importe quelle session : « utilise le MCP d'Argonis ». Le serveur donne son mode
  d'emploi à la connexion (et par l'outil `argonis_guide`).
- `argonis-desktop mcp status` dit où il est inscrit, `mcp uninstall` le retire,
  `mcp --demo` le fait tourner sur les données de démonstration.

Outils : `argonis_guide`, `argonis_servers`, `argonis_summary`, `argonis_findings`,
`argonis_target`, `argonis_vuln`, `argonis_remediation`, `argonis_announcements`,
`argonis_history`, `argonis_settings` (lecture, par section), `argonis_settings_update` (modifie les réglages du serveur, dépôts et jeton compris) et `argonis_triage` (écrit le suivi, avec l'historique du
dashboard ; demande un serveur Argonis récent). Les réponses sont courtes par défaut : cibles,
courbe de l'historique et réglages complets se demandent (`targets`, `days`, `section`). À la main :
`claude mcp add --scope user argonis -- ~/.local/share/argonis-desktop/argonis-desktop mcp`.

## Sécurité

| Élément | Choix |
| --- | --- |
| Clé de l'appareil | age hybride post-quantique ML-KEM-768 + X25519 (`age1pq1…`), générée sur le poste, jamais envoyée |
| Transport | TLS 1.3 uniquement, échange de clés **X25519MLKEM768 uniquement** (aucun repli classique) |
| Identité du serveur | certificat auto-signé épinglé par son empreinte SHA-256, reçue dans le QR code |
| Appairage | code à usage unique (10 min) + comparaison humaine d'un code à 6 chiffres ; l'application vérifie elle-même le code renvoyé par le serveur |
| Session | défi chiffré pour la clé de l'appareil, réponse = clair déchiffré, jeton de 15 min renouvelé automatiquement |
| Réponses | taille plafonnée (API : 32 Mo ; flux de mise à jour : 8 Mo) |
| Textes externes | affichés en texte brut, sans caractères de contrôle ni marques d'écriture bidirectionnelle ; une commande douteuse ne se copie pas ; seuls les liens `https://` s'ouvrent |
| Notifications | le texte du serveur n'est jamais lu comme une option ni comme du balisage |
| Mises à jour | HTTPS imposé, taille et SHA-256 ; signature Ed25519 du flux quand l'application est compilée avec la clé publique (voir [docs/RELEASING.md](docs/RELEASING.md)) |

La clé privée est stockée dans `profiles.json`, dans le dossier de configuration de
l'utilisateur (`~/.config/argonis-desktop/` sous Linux, droits 0600 ;
`%APPDATA%\Argonis\argonis-desktop\config\` sous Windows).

## Choix du framework : egui (eframe)

- **Rust pur, un seul binaire** sans webview ni runtime à installer, ce qui colle à la
  philosophie « un binaire » d'Argonis et évite d'embarquer un moteur web dans un outil
  de sécurité (Tauri l'aurait fait).
- **Linux et Windows avec le même code**, rendu OpenGL, X11 et Wayland chargés à
  l'exécution : rien à installer côté système pour compiler en CI.
- **Mode immédiat** : l'interface est une fonction de l'état ; la grille ne dessine que les
  lignes visibles et rien n'est redessiné au repos.
- Écarté : **Iced** (API encore mouvante, plus de code pour les tableaux), **Slint**
  (langage de balisage en plus, licence à surveiller), **Tauri** (webview, donc
  « interface web » déguisée).

## Développement

```
desktop/
  crates/argonis-client/    API, appairage, clé age, TLS épinglé, faux serveur (feature mock)
  crates/argonis-desktop/   application egui
  packaging/                fichier .desktop
```

```sh
cd desktop
cargo test                          # client (contre le faux serveur TLS) + lecture de QR
cargo run -p argonis-desktop -- --demo
cargo run -p argonis-client --example pair -- 'argonis://pair?…'   # essai contre un vrai principal
```

## Limites actuelles

- Pas encore de lecture du QR par webcam : passer par une capture d'écran ou le lien.
- La clé de l'appareil est protégée par les droits du fichier (0600), pas encore par le trousseau
  du système : un programme lancé sous votre compte peut la lire.
- Sous Windows, le fichier hérite des droits du dossier de l'utilisateur.
- Pas d'installateur MSI ni d'AppImage.
