# Dépôts et versions

Argonis lit vos dépôts d'infrastructure (manifestes, values Helm, Flux, Terraform, Ansible, Dockerfile) pour deux choses : dire où changer une version qui corrige une faille, et repérer les nouvelles versions de ce que vous déployez, à la Renovate. Il lit aussi vos registres privés pour inventorier les images.

## Brancher vos dépôts

Argonis ne devine pas vos dépôts : on les lui donne, depuis **Réglages › Connecteurs**, l'application desktop ou l'assistant MCP d'Argonis Desktop (`argonis_settings` pour lire, `argonis_settings_update` pour écrire). Ce sont des réglages comme les autres, appliqués sans redémarrage.

| Réglage | Rôle |
| --- | --- |
| `connectors.github_token` | jeton GitHub **en lecture seule** (droits *Contents* et *Pull requests* en lecture, *Commit statuses* en lecture facultatif pour l'état du CI) : cloner, lister les PR. Secret : jamais affiché, ni dans le HTML, ni dans l'API, ni dans les journaux. À défaut, `ARGONIS_GITHUB_TOKEN` sert aussi à cloner. |
| `connectors.forge`, `connectors.forge_url`, `connectors.forge_token` | une forge en plus de GitHub : `gitlab` (gitlab.com ou auto-hébergé) ou `forgejo` (Forgejo, Gitea, Codeberg), son adresse en https (`https://gitlab.com` ; http seulement pour une forge sur la machine même, le jeton ne partant jamais en clair) et un jeton **en lecture** (GitLab : *read_api* et *read_repository* ; Forgejo : *repository* et *user* en lecture). Ses dépôts sont listés, clonés et testés comme ceux de GitHub, sans le suivi des PR de Renovate. Secret, comme le jeton GitHub. |
| `connectors.repos` | une ligne par dépôt : `organisation/nom`, `nom=https://github.com/org/depot.git@branche`, `nom=/chemin` (dossier local), ou une organisation entière : `github:org/*`, `gitlab:groupe/*` (sous-groupes compris, `gitlab:groupe/sous-groupe/*` pour un seul) ou `forgejo:org/*`, la forge GitLab ou Forgejo étant celle des réglages ci-dessus. Tous ses dépôts non archivés sont suivis, ceux créés ensuite compris (la liste est relue toutes les 30 min) ; un compte personnel se lit de la même façon. Un dépôt d'un groupe porte son chemin sous le groupe : `deploy` pour `groupe/deploy`, `prod-deploy` pour `groupe/prod/deploy` (deux sous-groupes peuvent avoir un dépôt de même nom). Un nom déjà pris par un autre dépôt est signalé et ce dépôt n'est pas suivi : suivez-le à part, sous un autre nom. Jamais de jeton dans l'adresse. |
| `connectors.repo_map` | rattachement dépôt → cible, quand le chemin ne suffit pas : `dépôt:préfixe=motif`, par exemple `gitops-boutique:apps/overlays/prod/=*prod*` (le motif se lit sur l'identifiant, le nom ou le nœud de la cible). |
| `connectors.pr_interval` | fréquence de lecture des PR (1 h par défaut, 5 min au plus court, `off`). |
| `connectors.open_pr`, `connectors.github_write_token` | ouvrir des PR depuis Argonis (désactivé par défaut) : le bouton « Ouvrir la PR » d'une action qui a une version cible connue mais aucune PR. Le jeton d'écriture est distinct du jeton de lecture. Argonis ne fusionne rien : vous relisez et fusionnez. |
| `connectors.proxmox_token`, `connectors.proxmox_ignore` | nœud Proxmox VE : voir [Incus et Proxmox](incus-proxmox.md). |

Chacun a sa variable d'environnement ([Variables](variables.md)).

**Un dépôt privé, sans lire de documentation.** L'onglet donne, pour GitHub comme pour GitLab ou Forgejo, les droits minimaux du jeton et un bouton qui ouvre sa page de création (pré-remplie avec le nom et les droits sur GitHub et GitLab). Dès que le jeton est collé, Argonis lit les dépôts qu'il voit et les propose en cases à cocher. Sous les cases, chaque organisation du jeton se suit entière d'un clic (« Suivre toute l'organisation »), sur GitHub comme sur GitLab ou Forgejo ; ses dépôts sont alors cochés « via » elle. Une erreur dit quoi corriger : jeton refusé ou expiré (avec le lien pour en recréer un), droit manquant (lequel), dépôt introuvable, forge injoignable.

**« Tester le connecteur »** (Réglages, ou `POST /api/v1/settings/test-connector`) dit, dépôt par dépôt, s'il est lisible avec ce jeton et combien de PR de Renovate sont vues ; une erreur dit pourquoi (« dépôt introuvable ou jeton sans accès »).

### Ce que ça change dans le plan d'action

Au lieu d'un `kubectl rollout restart` ou d'une commande à la main, l'action dit *« Fusionner la PR #457 : infisical/infisical v0.167.23 → v0.167.28 (`flux/tooling/apps/infisical/helmrelease.yaml` ligne 19) »*.

- Le tag d'une image écrit dans les `values` d'un HelmRelease est lu comme celui d'un manifeste ; la cible est reconnue par ses labels Flux/Helm lus sur le Deployment (pas seulement le pod).
- Une PR en brouillon, en conflit ou dont la CI échoue est signalée ; si une version plus récente que celle de la PR existe, aussi. Une PR fusionnée reste 48 h comme *« fusionnée, en attente du déploiement par Flux »*.
- Sans PR, l'action propose `argonis bump apply <dépôt> --pr`, ou le bouton « Ouvrir la PR ». Sans aucun dépôt connecté, elle dit « aucun dépôt connecté ».

**Rattachement** : une déclaration est rattachée à une cible, dans l'ordre, par le nom et l'espace de noms de la release Flux, par vos règles `repo_map`, puis par le nom du cluster dans le chemin du fichier (`infra.tooling.vm` → `flux/tooling/…`). S'il en reste plusieurs, toutes sont montrées et l'action le dit : mieux vaut deux lignes que la mauvaise.

Exemple pour une infrastructure `infra` (OpenTofu, Ansible, Flux) et une application `boutique` déployée par `gitops-boutique` :

```
connectors.repos:
  infra=https://github.com/mon-org/infra.git@main
  boutique=https://github.com/mon-org/boutique.git@main
  gitops-boutique=https://github.com/mon-org/gitops-boutique.git@main
connectors.repo_map:
  gitops-boutique:apps/overlays/prod/=*prod*
```

Limites : GitHub seulement pour les PR (les autres dépôts sont clonés sans suivi des PR) ; un seul jeton de lecture pour tous les dépôts ; `argonis bump apply --pr` en ligne de commande écrit avec `ARGONIS_GITHUB_TOKEN` (jeton distinct, avec droit d'écriture).

## Suivre les nouvelles versions

Argonis repère les composants versionnés que vous déployez et dit ce qui a changé. Page **Versions** du dashboard, ou en ligne de commande :

```sh
argonis bump check ~/gitops --notes          # liste les mises à jour, avec les notes de version
argonis bump apply ~/gitops --pr             # applique patch, minor et other (tags flottants…) et ouvre la demande de fusion GitHub
argonis bump apply ~/gitops --types major    # les sauts majeurs, quand vous êtes prêt
```

`--base` choisit la branche cible de la demande de fusion. Sur le serveur, le nom d'un dépôt surveillé suffit (`argonis bump apply gitops --pr`).

Repéré dans vos dépôts : images (manifestes Kubernetes, Kustomize `images:`, Dockerfile, docker-compose, Flux `OCIRepository`), **charts Flux `HelmRelease`**, **providers et modules Terraform/OpenTofu**, **collections et rôles Ansible**, **actions GitHub**. Sont aussi vérifiées les images des conteneurs en cours d'exécution : un tag flottant (`latest`) est signalé, avec la dernière version à épingler.

Les versions fixes sont réécrites ligne à ligne (une ligne modifiée entre-temps n'est jamais devinée) ; les plages et les références par condensat sont laissées telles quelles. La demande de fusion reprend les notes de version GitHub publiées entre votre version et la nouvelle. Flux, `terraform apply` ou `ansible-playbook` appliquent ensuite la fusion : c'est ce qui rend les mises à jour automatiques sans que l'outil ait la main sur le cluster.

Le collecteur surveille en continu les dépôts de `connectors.repos` (ou `ARGONIS_BUMP_REPOS="gitops=https://github.com/moi/gitops.git@main"`), une fois par jour par défaut (`ARGONIS_BUMP_INTERVAL=24h`, `off` pour désactiver). Ils sont clonés dans `ARGONIS_BUMP_DIR` (`/var/lib/argonis/repos`).

## Registres privés

**Pour lire les tags**, le collecteur utilise, dans l'ordre : les identifiants de k3s ou RKE2 (`/etc/rancher/k3s/registries.yaml`, section `configs`), ceux des `imagePullSecrets` des pods (nommés dans `rbac.pullSecrets` du chart), puis `~/.docker/config.json` de root (ou `DOCKER_CONFIG` : le compte que `registry.existingSecret` donne au chart). Un compte robot Harbor en lecture suffit. Les identifiants restent en mémoire du collecteur, jamais en base.

**Dans un cluster (chart)**, le plus simple est un compte du registre à Argonis seul : `registry.existingSecret` monte un Secret `kubernetes.io/dockerconfigjson` de son espace de noms. Il vaut pour toutes les images du registre, de tous les espaces de noms, y compris ceux qu'une équipe crée plus tard, sans aucun droit sur les secrets des équipes. `rbac.pullSecrets`, lui, demande une entrée par espace de noms, et un espace créé plus tard reste refusé jusqu'au `helm upgrade` suivant. Ce que ce compte ouvre : toutes les images que ses droits atteignent, pas seulement celles qui tournent, et quiconque lit les secrets de l'espace d'Argonis (ou entre dans son pod) peut s'en servir. Donnez-lui donc le rôle le plus étroit qui suffit :

| Registre | Compte |
|---|---|
| Harbor | compte robot, droit `pull` (« Pull Repository ») sur les seuls projets qui tournent dans le cluster |
| GitLab | jeton de déploiement du groupe ou du projet, portée `read_registry` |
| GitHub (ghcr.io) | jeton classique `read:packages` d'un compte de service (les jetons à grain fin ne lisent pas les paquets) |
| Docker Hub | jeton d'accès « Read-only » (« Public Repo Read-only » si les images sont publiques et que seule la limite de téléchargements gêne) |

```sh
kubectl -n argonis create secret docker-registry argonis-registre \
  --docker-server=harbor.exemple.org --docker-username='robot$argonis' --docker-password=<jeton>
helm upgrade argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --reuse-values --set registry.existingSecret=argonis-registre
```

Plusieurs registres : un seul Secret, dont le `config.json` les liste (`kubectl create secret generic argonis-registre --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson=config.json`). Un compte ajouté au Secret est lu à l'analyse suivante ; changer de Secret relance le pod. Un chart en `mode=secondaire` (autre cluster) prend la même valeur, avec son propre Secret.

Le **même trousseau sert au téléchargement des images à inventorier** : `imagePullSecrets` du pod, identifiants vus sur d'autres pods, `registries.yaml` de k3s ou RKE2, puis `~/.docker/config.json`. Avec k3s, les nœuds tirent leurs images avec `registries.yaml` et les pods n'ont aucun `imagePullSecrets` : c'est ce fichier qu'Argonis lit. Sur un hôte Incus, le collecteur le lit **dans la VM** (par l'API Incus, comme le kubeconfig) ; installé sur le nœud lui-même, il lit le fichier local. Aucun secret à recopier.

### Images non analysées

Une image qui ne s'analyse pas n'a aucune faille connue, ce qui ne veut pas dire qu'elle n'en a pas. Argonis ne la compte donc jamais comme saine :

- **À faire** a un geste d'entretien par registre et par cause, avec la marche à suivre et la commande. Exemple : « 3 images de harbor.exemple.fr non analysées : accès refusé ». Filtre : **cibles non lues**.
- **L'Aperçu** dit « 3 cibles non lues » à côté de son verdict. Tant qu'une cible n'a pas été lue, il ne dit jamais « rien à faire ».

Une image déjà lue une fois garde son inventaire quand une nouvelle lecture échoue : c'est la même image (même condensat), donc ses failles restent justes. Elle ne compte pas parmi les cibles non lues.

| Cause | Message | Que faire |
|---|---|---|
| Accès refusé | « accès refusé par le registre » (avant 0.17 : « refus d'accès de <registre> ») | Aucun des identifiants ci-dessus n'est accepté. Créez un compte en lecture seule : compte robot Harbor avec le droit pull sur le projet, jeton de déploiement GitLab `read_registry` ou jeton GitHub `read:packages`. Déclarez-le dans `registries.yaml` de k3s ou RKE2, section `configs`, ou, avec le chart, donnez-le par `registry.existingSecret` (ou nommez l'`imagePullSecret` des pods dans `rbac.pullSecrets`). Sur un hôte Docker : `sudo docker login <registre>`. |
| Image absente | « image absente du registre » | Le condensat exécuté n'existe plus, et le tag non plus : image retirée, nettoyée par une règle de rétention ou chargée à la main. Repoussez-la, ou revoyez la rétention pour qu'elle garde ce qui tourne. Quand seul le condensat a disparu, Argonis analyse le tag actuel, qui peut différer de l'image exécutée (une ligne d'avertissement dans le journal). |
| Limite de téléchargements | « limite de téléchargements du registre atteinte » | Docker Hub sans compte : 100 téléchargements par 6 heures et par adresse. Donnez un compte, même gratuit : `sudo docker login`, ou `registries.yaml`. |
| Registre injoignable | « registre injoignable », nom inconnu, connexion refusée ou qui n'aboutit pas (pare-feu, poignée TLS trop lente), certificat | Joignez le registre depuis la machine qui analyse : `curl -sSI https://<registre>/v2/`. Un certificat privé s'ajoute aux autorités de la machine. |
| Délai dépassé | « analyse abandonnée après 20m0s » | Image trop lourde pour la mémoire du collecteur (il ralentit au-delà de `MemoryHigh`), ou téléchargement trop lent : `sudo systemctl set-property argonis-collector MemoryHigh=2G MemoryMax=3G` (`argonis-secondary` sur un secondaire ; sous Kubernetes, `resources.collector.limits.memory` du chart). |
| Trop lourde | « image trop lourde : plus de place pour l'exporter » | Le dossier temporaire (`ARGONIS_TMP_DIR`, `/var/lib/argonis/tmp`) est plein : libérez de la place, ou pointez-le vers un disque plus grand. |

Le geste groupe par registre les refus, absences, limites et registres injoignables. Il groupe par machine les délais et le manque de place, qui viennent de la machine qui analyse. Les secondaires d'une version plus ancienne sont classés aussi : Argonis reconnaît leurs anciens messages.

Une API Kubernetes lente (VM chargée) est interrogée par pages de 100 pods, avec un réessai sur délai dépassé.

Un registre privé fait d'une image une image « développée par vous », sauf ses projets de cache : voir [Ce que vous développez, et ce que vous utilisez](failles.md#ce-que-vous-développez-et-ce-que-vous-utilisez).
