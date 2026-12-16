# Argonis sur une infra Incus + k3s + Flux + Harbor privé

Statut : **à approuver** (rien n'est construit).

## Pourquoi

Argonis est installé sur l'hôte Incus du repo `infra` (OpenTofu → Ansible → Flux, 4 clusters k3s en VM Incus, Harbor privé sur le cluster tooling). Il voit déjà 5 machines et ~190 cibles, mais :

1. la seule action proposée est `sudo apt update && sudo apt upgrade -y` sur l'hôte, alors que l'hôte se gère par Ansible ;
2. certaines images de Harbor ne se lisent pas (`consult-api` : NOT_FOUND sur le condensat), donc 0 paquet ;
3. Argonis ne distingue pas ce qui est **utilisé** (falco, crowdsec, elastic… : on bump la version) de ce qui est **développé** (`calebasse/*`, `library/*`, rhyzom, featapp : on reconstruit) ; tous les conteneurs sont rangés « utilisés », donc leurs failles sont du bruit et aucune action n'apparaît ;
4. les mises à jour dans `infra` n'ont pas de procédure sans coupure.

Réussite : `argonis_actions` dit, pour chaque cible, le geste exact dans cette infra (fichier ou PR à toucher, playbook ou commande `cli.sh`), et aucune image du Harbor n'échoue en silence.

## Hors périmètre

- Argonis ne déploie rien : il propose, ouvre une PR, ne merge jamais.
- Pas de nouveau connecteur de registre générique (Harbor API) au-delà du pull.
- Pas de refonte de la topologie (second nœud) : c'est une décision d'infra, signalée mais pas faite ici.

## Contraintes

- Deux processus (collecteur root / web sans privilèges) : tout accès GitHub passe par le collecteur, déclenché par une demande en base (`meta`), comme les autres actions root.
- Les secrets (jeton GitHub, compte robot Harbor) ne sortent jamais (HTML, API, MCP).
- Champs d'API additifs seulement ; contrat documenté dans `docs/api.md`.
- Code, commentaires et interface en français.

## Approches considérées

| | Description | Compromis |
|---|---|---|
| A. Réglages seuls | Origine par préfixe de registre, hôte « géré par Ansible », repli sur le tag. Aucun accès au repo infra. | Rapide, sans secret. Les actions disent « modifiez la version de l'image » sans dire où. |
| **B. A + repo infra en lecture, puis PR (retenue)** | Argonis lit le repo GitOps, retrouve fichier et ligne, repère une PR Renovate déjà ouverte, sinon ouvre la sienne. | Plus de travail ; demande un jeton GitHub. Donne le geste exact, et la PR est l'objectif de l'utilisateur. |
| C. Tout en PR d'emblée | Écriture GitHub dès la première version. | Plus risqué : écriture avant d'avoir validé que la recherche du fichier est fiable. |

Choix : **B**, en deux étapes (lecture seule, puis écriture). L'utilisateur veut la PR « à la Renovate » ; le fichier à modifier est le repli si l'étape 2 s'avère trop lourde.

## Conception

### Étape 1 : corrections sans dépendance (version `v0.4.x`)

1. **Repli sur le tag.** `kube.SaveImage` : si le téléchargement par condensat échoue en 404/NOT_FOUND, réessayer sur `repo:tag` ; si le tag échoue aussi, état d'inventaire explicite « image absente du registre (retirée ou chargée à la main) ». Pas d'erreur brute en fiche.
2. **Origine par registre.** *Correction après lecture du code :* la détection par registre privé existe déjà (`collector.PrivateImage`, motifs `ARGONIS_OWN_IMAGES`, release v0.3.5 comprise). Deux manques réels : `library` est rangé parmi les caches d'images publiques (`mirrorPaths`), alors que dans ce Harbor c'est un projet de vos images (`docs-quartz`, `featapp`, `storybook`, `docs-committer`) ; et `ARGONIS_OWN_IMAGES` n'est pas un réglage modifiable depuis le dashboard, l'API ou le MCP. Donc : nouveau réglage `origin.own_images` (liste, un motif par ligne, ex. `harbor.tools.rhzmatik.com/library/*`) dans `settings.Fields`, pris en compte dans `Effective` et `valueOf`, qui complète `ARGONIS_OWN_IMAGES`. `PrivateImage` ne change pas. Le forçage manuel par cible reste prioritaire.
3. **Hôte géré par un outil.** Nouveau réglage `host.update_commands` (liste, une ligne `cible=commande`, `*` pour toutes), ex. `infra=./cli.sh host upgrade`. `hostSteps` l'utilise à la place de `apt update && apt upgrade`, sans préfixe `sudo`. Sans réglage : comportement actuel inchangé. La valeur propre à cette infra se pose côté `infra`, pas dans ce binaire.
4. **Identifiants de registre.** *Ajout après le rapport d'analyse :* `crowdsec-ui` échoue en UNAUTHORIZED parce que les nœuds k3s reçoivent leurs identifiants Harbor par `/etc/rancher/k3s/registries.yaml` et non par des `imagePullSecrets`. Le collecteur tourne sur l'hôte Incus : il lit ce fichier **dans la VM** par l'API Incus (comme le kubeconfig), puis les identifiants appris des autres pods (dans un ordre stable), avant le trousseau par défaut. *Correction après revue : la première version supposait un collecteur dans la VM.*
5. **API Kubernetes lente.** *Ajout :* staging et feat échouent sur « liste des pods : délai dépassé ». Pages de 100 au lieu de 500, un réessai sur délai dépassé, message lisible. *Correction après revue :* la cause probable est la sélection de l'adresse de la VM (`Addresses[0]` sur une map à l'ordre aléatoire, qui retenait parfois la passerelle `cni0` 10.42.0.1) ; elle est corrigée dans `internal/incus`. Pages et réessai restent comme garde-fou.
6. **Registres privés (docs).** Documenter le compte robot Harbor en pull-only (projet `calebasse`, `library`) et le brancher à l'environnement du collecteur via `~/.docker/config.json` (déjà lu par `authn.DefaultKeychain`) pour les images dont les `imagePullSecrets` ne sont pas lisibles.

### Étapes 2 et 3 : déjà dans le produit (découvert pendant l'exécution de l'étape 1)

Argonis sait déjà surveiller un dépôt GitOps et ouvrir la PR : `ARGONIS_BUMP_REPOS="infra=https://github.com/rhyzom-io/infra.git@main"`, `ARGONIS_BUMP_INTERVAL`, `ARGONIS_GITHUB_TOKEN` (dépôt privé), puis `argonis bump apply infra --pr` ; une fois le dépôt surveillé, l'action donne le fichier et la ligne avec un lien (README, « Suivre les nouvelles versions »). Présent depuis v0.3.5. Il reste donc surtout de la **configuration côté `infra`** (variables du collecteur dans `install-argonis.yaml`, jeton GitHub fine-grained en secret SOPS) et à **vérifier** que ses extracteurs lisent bien vos HelmRelease et manifestes sous `flux/**`. Ce qui s'écrirait en Go (réglages modifiables depuis le dashboard pour `bump.repos`, lien PR Renovate existante) est un plan à part, à décider après essai.

Texte d'origine de ces étapes, conservé pour mémoire :

### Étape 2 : repo GitOps en lecture seule

- Réglages : `gitops.repo` (`rhyzom-io/infra`), `gitops.branch`, `gitops.token` (secret, fine-grained, lecture du contenu et des PR).
- Pour une action « image plus récente » d'une cible « utilisée » : rechercher dans `flux/**/*.yaml` le dépôt de l'image, retenir le fichier et la ligne (HelmRelease `values`, `image:` de Deployment). Plusieurs clusters (dev, staging, tooling) ⇒ plusieurs fichiers, tous listés.
- Chercher une PR ouverte d'un auteur Renovate qui touche ces fichiers pour la même image. Trouvée : l'action devient « mergez la PR n° X ». Sinon : « modifiez `fichier:ligne`, version cible Y ».
- Champs additifs dans l'action (`gitops_file`, `gitops_line`, `pr_url`) ; `docs/api.md` mis à jour ; MCP et dashboard les affichent.

### Étape 3 : ouverture de la PR

- Jeton avec écriture (contenu + PR). Le web dépose une demande, le collecteur ouvre la branche `argonis/bump-<image>-<version>`, modifie la ligne, ouvre la PR avec en description les CVE corrigées (fixes, exploitées). Jamais de merge, jamais de push sur la branche par défaut.
- Idempotent : pas de seconde PR si la branche ou une PR ouverte existe.
- Si une PR Renovate existe déjà, ne rien ouvrir : proposer de la merger.

### Repo `infra` (travail séparé, hors binaire Argonis)

Commandes `./cli.sh` pour les mises à jour progressives, dans l'ordre de faisabilité :

- `host upgrade` : `apt` sur l'hôte via Ansible ; refuse d'enchaîner un redémarrage sans confirmation (il coupe les 4 VM).
- `app bump` : applique un bump d'image, attend le rollout, vérifie la santé ; revient en arrière sinon.
- `cluster drain/rolling` pour k3s/OS : **impossible sans coupure tant qu'un cluster n'a qu'un manager**.

Prérequis à constater, pas à cacher : `replicas: 1` sur rhyzom et consult, aucun PodDisruptionBudget. Un bump d'image ne peut être sans coupure qu'avec ≥2 réplicas et un PDB.

## Laissé au constructeur

- Format exact des réglages et de leurs libellés.
- Méthode de recherche dans le repo (API de contenu git vs clone superficiel).
- Découpage des tests ; nom des commandes `cli.sh`.

## Hypothèses à vérifier avant l'étape 1

- La cause du NOT_FOUND de `consult-api:debug-glibc` (image chargée à la main ? nettoyée ?) n'est pas confirmée : le repli sur le tag la masque ou la révèle, il ne la prouve pas.
- Les clusters n'ont qu'un manager chacun (d'après `terraform/instances/*`) : à confirmer.
