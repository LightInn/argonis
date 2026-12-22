# Argonis Desktop

Application de bureau (Linux et Windows) pour consulter un principal Argonis sans passer
par le dashboard web : vue d'ensemble par sévérité, machines, applications Coolify, liste
filtrable des failles et détail de chaque avis.

Elle ne lit que des **synthèses**, jamais les inventaires bruts ni les secrets, et ne peut
rien modifier sur le serveur. Le contrat de l'API est dans [`docs/api.md`](../docs/api.md).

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
la télécharge (taille et SHA-256 vérifiés) et propose « Installer et relancer » dans la barre
d'état. Elle se coupe dans *Réglages*. Les compilations locales (`-dev`) ne cherchent rien.

Pour essayer sans serveur : `argonis-desktop --demo` démarre un faux principal local avec
des données d'exemple (identifiants `DEMO-…` fictifs) et confirme l'appairage tout seul.

Raccourcis : `Ctrl+K` palette de commandes, `1` `2` `3` pages du serveur, `4` projets, `Ctrl+R` ou `F5` actualiser.

## Développer

```bash
cargo run -p argonis-desktop -- --demo           # l'application avec un faux serveur
cargo test --profile fast                        # tests (profil rapide)
cargo clippy --all-targets -- -D warnings
ARGONIS_PAGE=findings cargo run -p argonis-desktop -- --screenshot /tmp/failles.png
```

Structure : `src/app/` (état, travaux de fond, barre du haut et palette, une page par fichier),
`src/ui/` (le thème Atlas : jetons, metasquares, paysage, composants ; voir
[docs/theme-atlas.md](docs/theme-atlas.md)), `src/platform/` (mises à jour, installation),
`src/common/` (réglages, version, dates, QR). Publier : [docs/RELEASING.md](docs/RELEASING.md).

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
| Textes externes | résumés et détails des avis affichés en texte brut ; seuls les liens `https://` sont cliquables |

La clé privée est stockée dans `profiles.json`, dans le dossier de configuration de
l'utilisateur (`~/.config/argonis-desktop/` sous Linux, droits 0600 ;
`%APPDATA%\Argonis\argonis-desktop\config\` sous Windows).

## Choix du framework : egui (eframe)

- **Rust pur, un seul binaire** sans webview ni runtime à installer, ce qui colle à la
  philosophie « un binaire » d'Argonis et évite d'embarquer un moteur web dans un outil
  de sécurité (Tauri l'aurait fait).
- **Linux et Windows avec le même code**, rendu OpenGL, X11 et Wayland chargés à
  l'exécution : rien à installer côté système pour compiler en CI.
- **Mode immédiat** : l'interface est une fonction de l'état, idéal pour un tableau de bord
  en lecture qui se rafraîchit ; tableaux triés, filtres et panneaux redimensionnables
  fournis par `egui_extras`.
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
- La clé est protégée par les droits du fichier, pas encore par le trousseau du système
  (Secret Service, Windows Credential Manager).
- Pas d'installateur (MSI, AppImage) ni de mise à jour automatique.
