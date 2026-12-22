# Traiter les failles

Argonis part de ce que vous pouvez faire, pas du nombre de failles : une même mise à jour d'image en corrige cent. Cette page dit comment lire le plan d'action, suivre une faille et comprendre ce qui est masqué.

## Le plan d'action

L'**Aperçu** donne d'abord les gestes à faire **maintenant** (ils corrigent une faille pertinente exploitée en vrai ou urgente), puis les suivants (« Ensuite »), et une carte où chaque projet est une île, une case par cible, colorée selon l'action la plus pressante (maintenant, important, à prévoir, rien à faire). La page **À faire** donne le plan complet : les PR prêtes à fusionner, « Maintenant », « Ensuite », « Entretien », puis, repliés, les gestes décidés. « Entretien » réunit, à part et après les gestes qui corrigent une faille qui vous concerne, les gestes qui ne corrigent aucune faille qui vous concerne (base sans sauvegarde trouvée, Argonis en retard, cibles non lues, nœuds sans Argonis, versions non déterminées, puis ce qui ne corrige que du bruit) : une ligne par geste, ou une ligne par genre au-delà de cinq. « Ensuite » montre ses huit premières lignes, puis une ligne par genre (« 31 reconstructions sur une base à jour · 14 projets · jusqu'à 40 corrigées par geste ») qui se déplie ; rien n'est caché, les nombres sont ceux des onglets, et un onglet (`?kind=`) montre son genre en entier. L'Aperçu range de la même façon, en plus court : ses lignes par genre mènent à l'onglet du genre. Chaque action dit combien de failles elle corrige, ce qu'il en reste sur ces cibles après coup, et comment la faire :

| Origine des failles | Action proposée |
|---|---|
| Paquets système de l'hôte | mettre à jour les paquets (`apt`, `apk`, `dnf`, `zypper`) |
| Image utilisée telle quelle (runner, base de données…) | passer à une version plus récente de l'image (« jusqu'à N » : cela dépend de ce que l'éditeur a intégré), redéployer depuis Coolify |
| Paquets système ou fournis par l'image de base d'une image que vous construisez | reconstruire sans cache, ou monter la ligne `FROM` |
| Dépendance déclarée par votre projet | la monter à la version qui corrige tout (`npm install x@4.20.0`, `go get`, `cargo add`…) |
| Dépendance indirecte, ou paquet copié dans l'image (archive `.jar`) | monter chaque paquet à la version nommée (« log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) ») : par les dépendances directes qui le tirent, ou en rafraîchissant le lockfile quand il y en a un ; sans manifeste ni lockfile, là où le fichier est ajouté |
| Bibliothèque standard de Go | recompiler avec une version de Go plus récente |

L'action dit aussi **où** agir, selon le déploiement de la cible :

| Déploiement | Ce que propose l'action |
|---|---|
| Coolify | « Redeploy » (sans cache pour l'image de base), lien vers la ressource |
| docker compose | `cd <dossier> && docker compose pull <service> && docker compose up -d <service>` |
| Kubernetes, manifeste appliqué à la main | `kubectl -n <ns> set image deployment/<nom> <conteneur>=<image>:<tag>`, ou `rollout restart` pour un tag flottant |
| Kubernetes, objet posé par un opérateur (ECK, CloudNativePG, Strimzi…) | la **ressource** à changer (`kubectl -n <ns> edit elasticsearch.elasticsearch.k8s.elastic.co <nom>`, champ `spec.version`) : l'opérateur annulerait un changement du StatefulSet. Déployée par Flux ou Argo CD, elle se change dans le dépôt, sans commande |
| Kubernetes, image déclarée dans un dépôt surveillé | le fichier à changer ou la PR à fusionner, jamais `kubectl set image` |
| Release Helm (chart tiers) | monter **le chart**, pas l'image : `helm upgrade <release> <dépôt>/<chart> --reuse-values --version <x>` |
| Flux (`HelmRelease`, `Kustomization`), Argo CD | changer la version **dans le dépôt GitOps** (pas dans le cluster, l'outil la remettrait), puis `flux reconcile …` / `argocd app sync …` |
| Instance Incus | `incus exec [--project p] <instance> -- sh -c 'apt update && apt upgrade -y'` |

**Vos propres commandes.** Quand vos machines se mettent à jour par Ansible, Terraform ou un script, la commande `apt` générique n'est pas la bonne. Le réglage **Mise à jour des machines (commandes)** (`host.update_commands`, Réglages › Analyses) donne la vôtre, une ligne par machine : `infra=./cli.sh update host` pour l'hôte, `infra.dev.dev-manager-01=./cli.sh update dev` pour une VM, ou `*=…` pour toutes. Le nom peut être celui de la cible, son nom de nœud tel que l'affichent le dashboard et le MCP (`infra.dev.dev-manager-01`), ou l'identifiant de la cible ; une ligne sans `=` est refusée à l'enregistrement. La commande s'affiche partout (dashboard, API, MCP) : n'y mettez aucun secret. L'action d'hôte l'affiche alors à la place de `apt`, avec le rappel de redémarrer si le noyau change.

**Dans vos dépôts.** Quand la version est écrite dans un dépôt surveillé (manifestes, values Helm, `HelmRelease`, Dockerfile…), l'action donne le fichier et la ligne avec un lien direct, ou la PR de Renovate qui la monte déjà ; `argonis bump apply <dépôt> --pr` réécrit ces lignes et ouvre la demande de fusion. Voir [Dépôts et versions](depots.md). Pour votre propre application, l'action rappelle de publier l'image (sur Harbor par exemple) puis d'en monter le tag dans le dépôt.

**Redéployer dans Coolify.** Sur les gestes d'image et de reconstruction d'une ressource Coolify, un bouton fait le geste sans ouvrir Coolify, une fois le redéploiement activé ([Installer](installer.md#brancher-coolify-plus-tard)).

**Revérifier.** Après une mise à jour ou un redéploiement, « Revérifier » sur un geste relit les seules cibles du geste (un secondaire relit sa machine), sans attendre le prochain tour ni toucher aux autres cibles. La ligne dit ensuite « corrigé ✓ », « en partie corrigé » ou « encore là », avec ce qui est parti et ce qui reste : « les 2 exploitées sont corrigées ; reste log4j-core → 2.25.4 (4 failles) ». Elle n'est en rouge que si le geste est encore urgent.

**Regroupements.** Deux applications construites depuis le même dépôt (production et préproduction, répliques) partagent leurs actions. Des projets construits sur la même image de base (mêmes paquets vulnérables aux mêmes versions) ne font qu'un geste : « Reconstruire 16 projets sur une base Debian à jour », qui les nomme. Quand une image plus récente a été téléchargée sous le tag de conteneurs qui tournent encore sur l'ancienne, le geste est « Redémarrer ces 12 bases : l'image à jour est déjà sur la machine » ; un conteneur lancé par l'identifiant de son image a un geste « Identifier l'image de … ». Les gestes Kubernetes nomment l'objet à changer (release Helm, HelmRelease Flux, application Argo CD, Kustomization ou manifeste), avec son « Où » et sa commande quand il y en a plusieurs.

**Mises à jour automatiques de l'hôte.** Le collecteur lit, sans rien exécuter, si la machine installe seule ses correctifs : unattended-upgrades (réglages de `apt.conf.d`, origines autorisées, minuteur, dernier passage, versions qui attendent dans la poche de sécurité) ou dnf-automatic (`automatic.conf`, minuteurs).

- Quand tous les correctifs du geste de l'hôte sont de la poche de sécurité, parus il y a moins de 48 h, et que l'outil n'est pas encore passé depuis, le geste devient « Les correctifs de sécurité de … s'installeront seuls cette nuit ». Jamais pour une faille exploitée, d'EPSS 10 % ou plus, ou sur une machine exposée : celles-là gardent leur geste et leur urgence.
- Si l'outil ne passe plus depuis 48 h, ou laisse attendre un correctif de sécurité plus ancien, le geste devient « unattended-upgrades ne passe plus sur … », avec où regarder.

**Sans correctif.** Les failles sans version corrigée publiée ne sont pas listées : elles sont comptées « en attente d'un correctif », consultables dans **Failles**. Seule exception : une faille exploitée en vrai sur une cible exposée, pour laquelle l'action est de réduire l'exposition en attendant. La page de chaque cible reprend ses actions.

**Système en fin de support.** Une machine, une instance Incus ou Proxmox, ou une image sous une version de Debian, d'Ubuntu ou d'Alpine que la sécurité ne suit plus ne recevra plus de correctif : ses failles en attente attendent pour rien. Un geste par version de système le dit, pour toutes les cibles qui la portent : « Migrer Debian 11 vers Debian 13 sur 1 machine, 2 instances et 5 images (plus suivie par la sécurité depuis août 2026) », avec le nombre de failles en attente qui ne seront jamais corrigées.

Le système se lit dans l'inventaire, pas dans les failles : un système fini pour lequel plus rien n'est publié n'a souvent aucune faille connue, et c'est là que le geste compte le plus. Il paraît donc dès qu'une machine, une instance ou une image que vous construisez porte un tel système, avec ou sans faille (« ses nouvelles failles ne sont même plus publiées : n'en voir aucune en attente ne veut pas dire qu'il n'y en a pas »), sur sa fiche comme dans À faire. Une image utilisée telle quelle n'y entre que par ses failles : la mettre à jour est d'abord l'affaire de son éditeur.

- Les machines et instances se migrent une version à la fois (`apt full-upgrade` après changement de version dans `sources.list`, `do-release-upgrade` d'une LTS à la suivante, branche de `/etc/apk/repositories`), après une sauvegarde ou un instantané.
- Les images se reconstruisent sur une base suivie (`FROM debian:13`), ou passent à une version de l'image d'éditeur construite sur cette base. Les reconstructions de ces images, regroupées ou non, sont fondues dans ce geste : c'est la même reconstruction, sur la version suivante.
- Ce qui compte, pour chaque distribution :
  - **Debian** : pendant la LTS, les correctifs arrivent par la même archive, sans rien faire : pas de geste. Après la LTS, le geste dit aussi si un support payant (ELTS) court encore : Argonis ne voit pas s'il est souscrit.
  - **Ubuntu** : après la maintenance standard, les correctifs ne s'installent plus qu'avec Ubuntu Pro (ESM). Le geste propose de migrer ou d'activer Ubuntu Pro, et ne compte rien « jamais ». Une machine qui a déjà des paquets `+esm` l'a : pas de geste pour elle. Après ESM, ou pour une version non LTS finie, c'est la fin, comme pour Debian.
  - **Alpine** : à la fin de la branche, plus rien.
- L'étape de ces failles devient « jamais : système en fin de support », et le plan compte à part celles qui n'attendent que sur de tels systèmes. Le geste n'est pas urgent par lui-même. Il le devient s'il reprend une reconstruction urgente.
- Les dates viennent d'[endoflife.date](https://endoflife.date), lu une fois par jour avec les services. Sans accès au réseau, ou avant la première lecture, Argonis se sert d'un repli embarqué, daté de sa version, et le geste le dit.

Directe ou indirecte : l'inventaire lit les manifestes et lockfiles (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements*.txt`, `Pipfile`, `go.mod`, `composer.json`, `Cargo.toml`, `Gemfile`, `pom.xml`) pour savoir quels paquets votre projet déclare et quelles dépendances directes tirent les autres.

La priorité (0 à 100) qui ordonne tout cela est expliquée dans [Alertes et rapport](alertes.md#priorité).

## Suivre une faille

![Suivi d'une faille](images/suivi.png)

Dans la colonne **Suivi** de chaque faille, « suivre… » ouvre un petit formulaire :

- **en cours** : quelqu'un s'en occupe ; la faille reste affichée et comptée.
- **reportée** 7, 30 ou 90 jours : masquée jusqu'à l'échéance, puis elle revient d'elle-même.
- **risque accepté** et **faux positif** : masqués des listes, des compteurs et des alertes. Une **justification est obligatoire**, car c'est une décision humaine, gardée dans l'historique.
- **à traiter** : rouvre la faille.

Le statut vaut pour la faille sur cette cible, tous paquets confondus. La case « écartées seulement » (et le lien « N écartée(s) ») liste ce qui a été masqué. Une faille suivie qui n'est plus détectée apparaît dans **Suivies et disparues** : c'est en général une correction réussie.

### Décider d'un geste entier

« Décider de ce geste », sous un geste de la page À faire, vaut pour toutes ses failles d'un coup : **en cours**, **reporté** jusqu'à une date, ou **risque accepté** avec sa raison. Le geste sort des urgents et des alertes, reste listé à part (replié) et compte dans le rapport de la semaine et l'historique ; ses failles gardent leur propre suivi.

La décision vaut pour le geste tel qu'il était. Elle tombe d'elle-même, et le geste redevient à faire, dès qu'une faille y entre (même peu grave), qu'une de ses failles devient exploitée en vrai ou urgente, qu'une de ses cibles devient exposée, qu'il devient urgent ou plus prioritaire, ou à la fin du report. Qu'une faille en sorte la laisse tenir. API : `POST /api/v1/actions/decision`, champs `decision` et `decided` ([api.md](api.md)) ; l'assistant MCP d'Argonis Desktop décide aussi d'un geste.

### Criticité et exposition

Sur la page d'une cible, **Criticité** ajuste la priorité de toutes ses failles : **critique** +10 (production, données sensibles), **faible** −15 (environnement de test). L'étiquette `env:prod` ou `env:test` fait de même ([Dossiers et étiquettes](dossiers.md)).

**Exposition.** Argonis devine qu'une cible est exposée par son adresse d'écoute (`0.0.0.0`, `::`, port publié sur toutes les interfaces) ou un domaine Coolify ; il ne voit ni le pare-feu ni le NAT. Deux corrections, dans cet ordre :

- **Déclarée** : l'étiquette `exposition:interne` ou `exposition:internet` l'emporte, posée sur la cible, ou sur la machine pour elle et ses conteneurs, à la main ou par une règle (`exposition:interne=node:db1`). Une étiquette propre au conteneur l'emporte sur celle de sa machine ; les deux à la fois valent `internet`. `exposition:interne` retire toute exposition : ni geste « Fermer », ni +10 de priorité, et les règles de bruit des cibles non exposées s'appliquent. `exposition:internet` garde ce que dit l'adresse d'écoute, même sans adresse publique visible (adresse 1:1 d'un hébergeur comme AWS ou GCP).
- **Constatée** : sans déclaration, le collecteur envoie les adresses de la machine (lues dans `/proc/net`) et le cloud qui l'héberge (lu dans `/sys/class/dmi/id`). Quand aucune adresse n'est publique (réseau privé, ULA, Tailscale) hors d'un cloud à NAT 1:1 (AWS, GCP, Azure, Oracle, IBM Cloud, Outscale…), « Fermer … à Internet » devient « Vérifier si … est joignable d'Internet » : un geste ni urgent ni accompagné de commande, qui dit comment vérifier depuis l'extérieur (`nc -zv <adresse publique> 5432`) et quelle étiquette poser. Les failles des services de la machine perdent alors le bonus d'exposition : non prouvée, l'exposition ne rend ni urgent ni alerté. Les ports publiés des conteneurs gardent la leur. L'étiquette `exposition:internet` rend le bonus.

La fiche de la cible montre son exposition et les adresses de sa machine.

### Cycle de vie et options de remédiation

Sous la version corrigée, chaque faille affiche son **étape** :

- **exposé** : aucune version corrigée publiée ;
- **jamais : système en fin de support** : aucune version corrigée publiée, et la version de la distribution n'est plus suivie par la sécurité : il n'en viendra pas ;
- **corrigé en amont** : le correctif existe mais l'image est utilisée telle quelle, c'est à son éditeur de le livrer ;
- **installable** : vous pouvez mettre à jour ;
- **déployé** : une faille suivie a disparu ; **vérifié** quand la cible a été réinventoriée sans elle pendant 24 h ;
- **annoncée** : une pré-annonce de la veille ([Veille](alertes.md#veille--pré-annonces-avis-sans-cve-machines-silencieuses)).

Le formulaire de suivi propose les **options de remédiation**, la plus adaptée marquée « conseillé » : **mettre à jour** (version cible), **contourner** (contournement extrait de l'avis quand il en décrit un), **réduire l'exposition** (port public, proxy, VPN), **couper** (selon la coupure tolérée), **reporter** (déconseillé pour une faille exploitée ou urgente), **non concerné** (quand la pertinence l'indique).

Elles s'appuient sur la **topologie** déclarée sur la page de la cible : son **rôle** (proxy, application, tâches de fond, base de données, cache, infrastructure ; deviné d'après l'image tant qu'il n'est pas fixé) et la **coupure tolérée** (aucune, quelques minutes, plusieurs heures, peut rester arrêtée). L'API (`/api/v1/remediation`) et l'outil MCP `argonis_remediation` donnent les mêmes options.

## Ce qui est masqué : la pertinence

La gravité brute ne dit pas si la faille vous concerne. Argonis range chaque constat dans un niveau de **pertinence**, distinct de la priorité, et masque par défaut ce qui est **probablement non atteignable** ou **non utilisé** (filtre « Pertinence » ; « N failles masquées » sur la vue d'ensemble, regroupées par paquet avec leur raison). Rien n'est supprimé.

**Constaté** (fait observé) :

- paquet Go dont le package vulnérable n'est pas dans le binaire (champ `imports` d'OSV comparé aux packages du binaire) ;
- binaire Go précompilé d'un outil de build livré par npm sous `node_modules` (esbuild, `@esbuild/linux-x64`, `esbuild-linux-64`, lefthook, magasin de pnpm compris) : ses failles de la bibliothèque standard de Go sont du bruit « outil de build », même liées et sur une cible exposée, et son geste est de mettre à jour le paquet npm. Les autres binaires Go livrés par npm, et un exemplaire hors de `node_modules`, restent pertinents ;
- dépendance du groupe « dev » d'un lockfile ; paquet embarqué dans npm, pip ou setuptools ;
- faille à vecteur local (AV:L/P) dans un conteneur ; faille propre à Windows ou macOS ;
- fichiers du noyau dans un conteneur (il tourne sur le noyau de l'hôte, même si la faille est exploitée ailleurs) ;
- conteneur arrêté (exited, dead, created : rien ne s'exécute, même une faille exploitée ; il redevient pertinent s'il redémarre) ;
- version non déterminée : le module principal d'un binaire Go compilé sans version (« (devel) », ou une pseudo-version `v0.0.0-…` quand aucune étiquette n'était atteignable) n'est comparé à aucune version corrigée. Argonis cherche d'abord sa vraie version sur l'image qui le livre (étiquette OCI `org.opencontainers.image.version`, sinon le tag, quand l'image est celle de ce module : `grafana/grafana:14.5.1` pour `github.com/grafana/grafana`). Le tag se lit sur tous les conteneurs et pods qui lancent cette image, et sur ses tags locaux (Docker), pas seulement le premier : l'un épinglé par condensat seul n'efface pas le tag d'un autre ; deux tags qui donnent deux versions différentes n'en donnent aucune. Une image déjà analysée reprend sa version, sans nouvelle analyse, dès qu'un conteneur la lance sous un tag de version (ou sous le nom qui rend son étiquette de version lisible). Cette version, une fois rendue, est gardée jusqu'à la prochaine analyse de l'image : un conteneur lancé ensuite sur la même image sous le tag d'une autre version n'y change rien (l'analyse, elle, ne retient aucune version quand deux tags se contredisent). Sans elle, ses failles sont masquées avec la raison « version non déterminée », à vérifier, même exploitées : rien ne dit que cette version est touchée. Le masquage n'est pas muet : un geste d'entretien par image, jamais urgent, le dit dans À faire et sur la fiche de la cible (« Grafana : version non déterminée, 12 failles non évaluées dont 3 exploitées ailleurs »), avec la parade : poser au build les étiquettes `org.opencontainers.image.version` **et** `org.opencontainers.image.source` (une étiquette de version sur une image au nom maison ne suffit pas : rien ne dit qu'elle est celle du module), ou nommer l'image comme le logiciel et la déployer sous un tag de version. Un binaire installé sur la machine, hors d'une image, n'a que lui pour dire sa version : il la porte s'il est construit avec Go 1.24 ou plus depuis une étiquette git, ou installé par `go install module@vX.Y.Z` ; sinon (Go plus ancien, paquet de distribution construit sans historique git), la vérifier à la main. La version du chart Helm n'est pas celle du logiciel. Une image que vous reconstruisez sous votre propre numérotation (`plateforme/grafana:1.0.4`) prêterait ce numéro au module : posez alors l'étiquette `org.opencontainers.image.version` au build, elle passe avant le tag ;
- et dans l'autre sens, gardés pertinents : paquet installé explicitement par un `RUN apt-get install`, faille du catalogue KEV.

**Une faille, un constat.** Les distributions publient une même faille par CVE (`UBUNTU-CVE-…`, `DEBIAN-CVE-…`) et dans des avis groupés (`USN-…`, `DSA-…`, `DLA-…`). Pour un même paquet, un avis dont toutes les CVE sont déjà là n'ajoute rien : il reste cité sur chacune (« avis de la distribution ») et se retrouve par la recherche. Un avis qui en porte d'autres garde un constat pour celles-là seulement. Une notice `LSN-…` annonce un correctif à chaud du noyau (Livepatch d'Ubuntu), pas une faille : elle ne compte jamais parmi celles qui vous concernent. Quand Livepatch est actif sur la machine, l'état de son noyau le dit.

**Exploitation héritée d'un alias.** KEV, EPSS et le score du NIST parlent d'une CVE, donc d'un logiciel. Un avis d'un autre écosystème (`GO-…`, `GHSA-…`) peut porter cette CVE en alias sans décrire ce logiciel : l'avis Go d'une réimplémentation de Brotli et le décodeur C de Google. Argonis compare le paquet de l'avis à l'éditeur et au produit du catalogue KEV et à la description du NIST. S'ils n'ont rien en commun, rien n'en est repris et le constat le dit : « Exploitation héritée de l'alias CVE-… (autre implémentation) ». Un avis sans score n'est jamais urgent sur son seul alias. Gardent l'exploitation : les paquets de distribution, les failles d'un protocole (HTTP/2), et un paquet dont l'avis cite l'éditeur ou le produit. Dans le suivi d'un constat, « partout » pose la même décision (un faux positif, par exemple) sur ce paquet dans tous les projets à la fois.

**Supposé** (hypothèse, jamais appliquée à une faille KEV ni à un paquet vu dans un binaire) :

- outil système de la couche de base d'une image (perl, tar, git…) ;
- fonctionnalité annexe de curl, openssl, glibc ou Python citée par la faille (FTP, NTLM, iconv…) ;
- EPSS < 1 % sur un paquet système de conteneur (hors failles de moins de 30 jours).

Limites : l'atteignabilité n'est mesurée qu'au niveau du package Go (pas de la fonction), et seulement pour les binaires Go ; pour les autres écosystèmes, un paquet applicatif non marqué « dev » reste pertinent. Les règles « supposées » sont des heuristiques : le bruit se consulte (`?relevance=noise`) et un constat se suit comme les autres. API : champs `relevance` et `relevance_reasons`, voir [api.md](api.md). Les collecteurs plus anciens fonctionnent, mais n'envoient pas les faits observés (dev, binaire Go) : mettez-les à jour pour en profiter.

## Ce que vous développez, et ce que vous utilisez

Un conteneur n'a pas le même sens selon que vous en écrivez le code ou que vous déployez le logiciel de quelqu'un d'autre. Chaque cible a donc une **origine** :

- **développé par vous** : l'hôte ; les applications Coolify construites depuis un dépôt git ; les **images construites sur la machine** (voir plus bas) ; les images qui correspondent à `ARGONIS_OWN_IMAGES` (ex. `ghcr.io/moi/*`) ; les pods annotés `argonis.io/own: "true"` ; les images d'un **registre privé** (Harbor, registre local, Artifact Registry…) sauf ses projets de cache (`dockerhub`, `proxy`, `*-proxy`, `*-cache`, `mirror`…), qui servent les images d'éditeurs. Vos dépendances sont les vôtres : toute faille pertinente est une action possible.
- **utilisé tel quel** : tout le reste (Meilisearch, Postgres, Traefik…). Vous ne corrigerez pas à la main les sous-dépendances d'une image d'éditeur : vous attendrez sa prochaine version. Ses failles ne sont donc rangées en « bruit » (avec la raison, rien n'est supprimé) que si elles ne sont ni **exploitées en vrai** (catalogue KEV) ni **très probablement exploitables** (EPSS ≥ 10 %). Ce qui reste en avant pour ces cibles, c'est la nouvelle version à installer ([Dépôts et versions](depots.md)).

Un registre privé range parfois **vos** images dans un projet que cette règle prend pour un cache (le projet `library` de Harbor, par exemple). Le réglage **Images développées par vous** (`origin.own_images`, Réglages › Analyses, un motif par ligne, ex. `harbor.exemple.fr/library/*`) ajoute ces images aux vôtres ; il s'ajoute à `ARGONIS_OWN_IMAGES`. Il vaut pour le collecteur principal et ses instances Incus ; une machine secondaire calcule l'origine avec sa propre configuration. Les conteneurs déjà enregistrés changent au prochain inventaire complet.

Une **image construite sur la machine** n'est publiée par personne : c'est votre code. Le cas typique est un `docker compose` avec `build: .`, qui donne une image `projet-service` sans registre. La fiche de la cible dit alors « développé par vous : image construite sur cette machine », et les failles des dépendances de l'application entrent dans À faire dès la première analyse. Argonis la reconnaît à deux signes, lus par le démon Docker :

- l'étiquette que `docker compose` pose sur les images qu'il construit (`com.docker.compose.image.builder`), quel que soit le magasin d'images de Docker, sur une image dont le nom n'a pas de dépôt (`projet-service`, le défaut de compose). L'étiquette part avec un `push` : une image construite par compose en CI, poussée puis tirée sous `ghcr.io/moi/app`, est aussi développée par vous, mais n'est pas construite sur la machine, et son tag flottant se compare toujours au registre ;
- l'absence de tout condensat de registre (`RepoDigests` vide). Ce signe ne vaut qu'avec le magasin d'images historique de Docker. Avec celui de containerd, par défaut sur les installations récentes, toute image a un condensat, même construite sur place : une image faite par `docker build` (sans compose) n'y est pas reconnue. Ajoutez-la à **Images développées par vous**, ou choisissez « développé par vous » sur sa fiche.

À l'inverse, une image d'éditeur chargée par `docker load` ou figée par `docker commit` n'a pas non plus de condensat dans le magasin historique : elle passe pour construite sur place. Choisissez « utilisé tel quel » sur sa fiche.

À la mise à jour, les failles de ces applications sortent du bruit. Ce ne sont pas des alertes : celles exploitées en vrai ou à EPSS élevé étaient déjà en avant, et les autres n'atteignent pas le seuil urgent (`ARGONIS_NOTIFY_MIN`, [Alertes](alertes.md)). Au seuil « haute » ou « moyenne », celles qui ont un correctif sur une cible exposée partent groupées par geste, dans un seul message. Une machine secondaire plus ancienne ne signale pas ses images construites sur place : rien ne change pour elle avant sa propre mise à jour.

La détection se corrige à la main sur la page de chaque cible (Origine : automatique, développé par vous, utilisé tel quel).

## Lire les résultats

- Une faille est comptée une fois par cible, même si plusieurs paquets la portent.
- **Corrigé en** donne la plus petite version corrigée au-dessus de celle installée. « pas encore » : aucun correctif publié, ou la base ne le précise pas.
- Pour les paquets Debian et Ubuntu, le nom affiché est le **paquet source** (par exemple `openssl` pour `libssl3`), car c'est ainsi qu'OSV les référence, et la version comparée est la sienne. Un paquet binaire peut en porter une autre : `tevent` (`2:0.16.2+samba4.22.11+…`) vient de samba 4.22.11, `login` d'util-linux, `gcc` de gcc-defaults ; c'est la version du paquet source, donnée par dpkg (`Source: samba (2:4.22.11+dfsg-0+deb13u3)`), qui est comparée aux avis. La correction passe en général par une nouvelle image de base ou un `apt upgrade`.
- Debian et Ubuntu disent aussi quelles failles ils ne corrigeront pas ou reportent (no-dsa, ignored, postponed, deferred, fin de suivi) : Argonis les range avec la raison de la distribution (`ARGONIS_DEBIAN_TRACKER_URL`, `ARGONIS_UBUNTU_TRACKER_URL`).
- « exposée » signale une cible joignable de l'extérieur : un port publié sur une autre adresse que `127.0.0.1`, ou un domaine déclaré dans Coolify (applications servies par son proxy). Elle se corrige par une étiquette ([Exposition](#criticité-et-exposition)).
- Ne rien trouver ne prouve pas qu'on est à l'abri : OSV ne couvre que les failles publiées, et certains binaires copiés à la main échappent à l'inventaire.

L'onglet **Historique** dit, après chaque analyse, ce qui a disparu (paquet mis à jour, paquet retiré, cible supprimée, avis révisé) et ce qui est apparu, jour par jour, avec le délai médian de correction et les décisions de suivi.

- **Une cause, une ligne.** « vps1 : noyau 6.8.0-88 → 6.8.0-90, 90 failles », « 6 paquets de db », « tar 7.5.2 → 8.1.5 sur 3 cibles » ; la ligne se déplie sur ses failles. Un jour chargé dit ce qui l'explique : première analyse d'une cible, avis publiés sur un paquet, mise à jour d'Argonis.
- **Ce qui n'est pas une faille** y est aussi (« Autres ») : gestes accomplis, PR ouvertes et fusionnées, signaux d'intrusion et leurs décisions, versions d'Argonis, analyses en échec. Argonis les note à partir de la version 0.22 (les signaux d'intrusion et les échecs, depuis toujours).
- **En tête** : ce qui est arrivé et parti dans la semaine, les urgentes encore ouvertes depuis plus de 7 jours, les courbes sur 30 ou 90 jours (pertinentes, urgentes, exploitées) et le délai médian de correction par gravité.
- **Chercher** : CVE, paquet, cible, projet, justification ; filtres par gravité, machine, projet, dossier, exploitée. Le journal affiché s'exporte en CSV ou en JSON.
- La fiche d'une faille et celle d'une cible ont leur frise, « Son histoire » : vue le, décidée le (et pourquoi), corrigée le (et par quelle version).

Dans la barre de navigation, Historique prend la place de Failles ; le registre des failles reste dans la palette (⌘K, `g` puis `f`), dans « Plus » sur un téléphone, et derrière chaque lien. Une session limitée à un dossier, qui ne voit pas l'historique, garde Failles.
