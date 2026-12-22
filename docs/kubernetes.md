# Kubernetes et k3s

Deux façons de suivre un cluster, qui se complètent :

- **dans le cluster** (chart Helm) : un pod lit les pods de tous les nœuds et télécharge leurs images ;
- **sur chaque nœud** (Argonis installé en service) : les paquets du système du nœud, et les pods qui y tournent.

## Dans le cluster : Helm, Flux, Terraform, Ansible

Argonis s'installe dans un cluster et se met à jour comme le reste de votre infrastructure.

| Outil | Fichiers | Rôle |
|---|---|---|
| **Helm** | `deploy/helm/argonis` | le chart (publié sur `oci://ghcr.io/lightinn/charts`) |
| **Flux** | [`deploy/flux`](../deploy/flux/README.md) | `HelmRepository` + `HelmRelease` : Flux suit les nouvelles versions du chart (`version: "0.x"`) |
| **Terraform** | [`deploy/terraform`](../deploy/terraform/README.md) | module : espace de noms, mot de passe, `helm_release` |
| **Ansible** | [`deploy/ansible`](../deploy/ansible/README.md) | rôle : Argonis en secondaire sur chaque nœud (paquets du système), ou en principal |

```sh
helm install argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --create-namespace \
  --set clusterName=prod --set ownImages='ghcr.io/moi/*'
```

Dans le cluster, Argonis lit les pods par l'API Kubernetes : des listes seulement (pods, services, Ingress, Gateways et leurs routes, IngressRoute de Traefik, Deployments, StatefulSets et DaemonSets pour leurs labels, les Jobs `helm-install-*` du contrôleur Helm de k3s pour reconnaître une release posée par un objet `HelmChart`, et les nœuds pour la version de k3s de chacun et leurs adresses). Il télécharge chaque image depuis son registre pour l'inventorier et regroupe les réplicas par charge de travail (`espace/déploiement`). Il détecte l'exposition : Services `LoadBalancer` et `NodePort`, `hostPort` des pods, et services publiés par une Ingress, une route de la Gateway API ou une IngressRoute de Traefik ([plus bas](#gateway-api)). Un `NodePort`, un `hostPort` ou un `LoadBalancer` n'est « ouvert sur Internet » que si l'une des adresses qui le publient (nœuds, répartiteur, `externalIPs`) est publique. Toutes privées (RFC 1918, ULA, CGNAT) : l'exposition n'est qu'« à vérifier ». Les failles du pod perdent le bonus d'exposition quand la machine du nœud est connue sans cloud, c'est-à-dire quand Argonis tourne aussi sur ce nœud. Avec le chart seul, le bonus reste, car une VM de cloud a son adresse publique hors de la machine. Nœuds illisibles, nœuds d'un fournisseur de cloud (`providerID`) ou répartiteur nommé : l'adresse d'écoute fait foi, comme avant. Quand Argonis se trompe, la décision « Pas exposée », sur la cible ou sur son geste, le lui dit.

Il ne monte ni le socket du moteur de conteneurs, ni le système de fichiers du nœud : le pod est non privilégié, sans capacité, en lecture seule. Il ne fait donc pas le contrôle d'intrusion des nœuds ; l'onglet **Intrusions** le dit une fois par cluster, et [Détecter une intrusion](intrusions.md#un-cluster-k3s-dans-des-vm-argonis-dans-le-cluster) dit comment l'obtenir (Argonis sur l'hôte des VM Incus, ou en secondaire sur chaque nœud). La mise à jour par le dashboard est masquée : c'est Flux ou Helm qui change la version. Argonis lit quand même chaque jour la dernière version publiée, et le geste « Argonis en retard » dit quand monter le chart ([Mettre à jour](installer.md#mettre-à-jour)).

### Première installation, par exemple trois nœuds k3s

- **Une seule release par cluster**, dans l'espace de noms `argonis` : elle lit les pods de tous les nœuds. Le pod est unique (`replicas: 1`, mise à jour `Recreate`) car la base SQLite n'a qu'un écrivain ; une seconde release ferait un second collecteur avec sa propre base.
- **Le nom du cluster** (`clusterName`) nomme aussi les cibles : choisissez-le avant la première analyse, un par cluster.
- **La base** est sur un volume de 2 Go. Sous k3s, la classe par défaut (`local-path`) écrit sur le disque d'un nœud et y attache le pod : si ce nœud disparaît, le suivi et l'historique aussi (une analyse refait l'inventaire). Une classe répliquée (Longhorn…) l'évite ; pas de NFS, où SQLite verrouille mal.
- **Les droits** : un `ClusterRole` en lecture seule, sans `get` ni secrets. La liste des nœuds donne la version du kubelet de chacun : sans Argonis sur les nœuds, le geste de k3s la compare à la dernière de sa branche (« Monter k3s v1.35.0+k3s1 → v1.35.12+k3s1 du cluster prod »).
- **Les images de registres privés** : le plus simple est un compte du registre en lecture, donné à Argonis seul (`registry.existingSecret`, un Secret `kubernetes.io/dockerconfigjson` de son espace de noms). Il vaut pour tous les espaces de noms, y compris ceux qu'une équipe crée plus tard, sans aucun droit sur les secrets des équipes ; il ouvre en revanche toutes les images que ce compte atteint (voir [Registres privés](depots.md#registres-privés), pour le rôle le plus étroit de chaque registre). Sinon, `rbac.pullSecrets` (`[boutique/harbor-robot]`) ajoute un `Role` par espace de noms, limité aux secrets nommés : une entrée par espace, et un espace créé plus tard reste refusé jusqu'au `helm upgrade` suivant. `rbac.readPullSecrets: true` fait la même chose sans liste, mais ce droit porte sur tous les secrets du cluster, et la liste des pods en donne les noms : à éviter. Argonis installé sur les nœuds k3s ou RKE2 lit plutôt `registries.yaml`, sans aucun de ces droits.
- **Les paquets des nœuds eux-mêmes** (système, services de l'hôte) ne se voient pas depuis un pod. Installez Argonis en secondaire sur chaque nœud (`deploy/ansible`) et ouvrez-lui la réception : `--set secondaries.enabled=true --set secondaries.publicURL=https://<ClusterIP du service>:8485`. Les NOTES du chart donnent la commande qui lit cette adresse, joignable depuis chaque nœud. Le jeton se crée dans le dashboard (Machines, « Ajouter une machine »).
  - Sur ces nœuds, le secondaire laisse les pods à la release, sans les compter deux fois : un nœud serveur voit lui-même le pod du chart, et pour un agent, qui ne le voit pas, c'est le principal qui écarte ses pods (voir « Jamais compté deux fois » plus bas). Il faut pour cela le même nom de cluster des deux côtés (dernier point).
  - Chaque nœud dit aussi son k3s : version lue dans le binaire (sans l'exécuter), fin de support de sa branche de Kubernetes, failles publiées au NIST. Sa mise à jour est **un geste par cluster**, depuis le nœud le plus en retard, serveurs d'abord puis agents, une branche à la fois.
  - Donnez à ces nœuds le même `ARGONIS_CLUSTER_NAME` que `clusterName`. Sinon le cluster prend le nom tiré de son autorité (`k8s-…`) : le même sur chaque nœud, mais différent de celui du chart.

**Administrer Argonis dans le pod.** Argonis sait qu'il tourne dans un pod (il y lit son espace de noms et sa release) : le dashboard et la CLI y donnent leurs conseils en `helm` et `kubectl`, jamais en `sudo`, systemd ou tunnel SSH.
- Une passkey : `kubectl -n argonis exec deploy/argonis -c web -- argonis passkey add` (`--lecture --dossier paiement` pour une équipe), puis la page de connexion par l'Ingress en HTTPS, ou en local par `kubectl -n argonis port-forward svc/argonis 8484` et `http://localhost:8484`.
- Le HTTPS : `--set ingress.enabled=true --set ingress.host=argonis.exemple.org` et `--set 'ingress.tls[0].hosts[0]=argonis.exemple.org'` (entre apostrophes : zsh lit `[0]` comme un motif de fichiers). Le chart en tire l'adresse du dashboard (`https://argonis.exemple.org`, pour les liens des alertes et les passkeys ; le réglage « Adresse du dashboard » la remplace) et croit le contrôleur d'Ingress sur `X-Forwarded-Proto` et `-For` : `ingress.trustedProxies`, par défaut le réseau des pods de k3s (`10.42.0.0/16`), à remplacer par celui de votre CNI ailleurs. Tout pod de ce réseau peut alors se dire n'importe quelle adresse ; videz la valeur si des pods non sûrs partagent le cluster.
  - Derrière le répartiteur de k3s (ServiceLB, pods `svclb-traefik`), Traefik ne voit pas l'adresse du visiteur mais celle du nœud par lequel il entre (`10.42.<nœud>.0` ou `.1` dans le journal des accès) : la limite des tentatives et l'alerte « adresse nouvelle » valent alors par nœud d'entrée, pas par visiteur. C'est mieux que sans proxy de confiance, où tous partageraient l'adresse du pod Traefik. Pour voir le visiteur, faites entrer le trafic par le nœud qui porte Traefik, avec `externalTrafficPolicy: Local` sur son service : sous k3s, un `HelmChartConfig` `traefik` dans `kube-system` avec `valuesContent: "service: {spec: {externalTrafficPolicy: Local}}"`, et le nom du dashboard pointé sur ce nœud. Le trafic entré par un autre nœud garde l'adresse de son pod `svclb`.
- La mise à jour : Flux la fait seul ; sinon le geste « Argonis en retard » donne la commande `helm upgrade` de cette release. L'interrupteur « Installer automatiquement » n'est pas proposé dans un pod. `argonis setup`, `update` et `restart` disent ce qui en tient lieu.

Les autres valeurs du chart (intervalles, `ignoreNamespaces`, `bumpRepos`, `webhooks`, Ingress, `extraEnv` pour toute variable `ARGONIS_*`) sont décrites dans `deploy/helm/argonis/values.yaml`.

### Plusieurs clusters

**Un principal, des secondaires en pod.** Pour voir plusieurs clusters dans un seul dashboard (production et préproduction, un cluster par région), installez le chart en principal dans un cluster et en secondaire dans chacun des autres. Pas deux principaux : ce seraient deux dashboards, deux bases, deux suivis des failles, et les équipes devraient chercher au bon endroit. Pas Argonis sur chaque nœud de l'autre cluster pour en lire les pods : chaque nœud ne lit que les siens, il en faut un par nœud, et un nœud oublié est un angle mort.

Le secondaire en pod lit tout son cluster avec les mêmes droits que le principal (le même `ClusterRole`, `registry` et `rbac.pullSecrets` compris), et envoie l'inventaire au principal par le lien des secondaires (port 8485, TLS épinglé). Il n'a ni dashboard, ni base, ni volume persistant : sa seule donnée à garder est sa clé, dans un Secret. Le principal le montre « secondaire · cluster preprod » ; ses cibles portent le nom de son cluster (`clusterName`), et les projets de deux clusters aux mêmes espaces de noms ne se mélangent pas.

1. **Principal** (production) : la réception des secondaires, joignable de l'autre cluster.

   ```sh
   helm upgrade --install argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --create-namespace \
     --set clusterName=prod --set secondaries.enabled=true --set secondaries.service.type=LoadBalancer
   ```

   `secondaries.service.type` crée un second service, `argonis-secondaires`, pour le seul port 8485 (le dashboard n'y passe pas) : `LoadBalancer` (répartiteur de l'hébergeur, MetalLB, ServiceLB de k3s) ou `NodePort` (`secondaries.service.nodePort` pour le fixer, sinon tiré entre 30000 et 32767). L'adresse de l'autre cluster n'est **pas** celle du service (ClusterIP), ni le port 8485 avec un `NodePort` : les NOTES du chart donnent la commande qui lit la bonne. Réglez-la dans `secondaries.publicURL` (`https://<adresse>:<port>`) : elle entre alors dans le jeton d'ajout.

2. **Jeton** : dashboard du principal, Réglages, Machines, « Ajouter une machine ». Dans un pod, il donne directement la commande `helm` du secondaire.

3. **Secondaire** (préproduction) :

   ```sh
   helm install argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --create-namespace \
     --set mode=secondaire --set clusterName=preprod --set join.token=<jeton>
   ```

   `join.url` donne l'adresse du principal si le jeton ne la porte pas (`secondaries.publicURL` non réglé). Le secondaire s'enregistre au premier démarrage (`kubectl -n argonis logs deploy/argonis` : « secondaire enregistré auprès du principal ») ; le jeton expire au bout d'une heure, mais ne sert plus : la clé suffit, même pod recréé. Une machine révoquée dans le dashboard ne revient pas seule au redémarrage du pod, même dans l'heure du jeton : il faut un jeton créé après la révocation (`helm upgrade … --reuse-values --set join.token=<jeton>`). La clé est tirée à l'installation dans le Secret `argonis-key` et gardée après `helm uninstall`. Avec Argo CD ou `helm template` (pas d'accès au cluster au rendu), donnez-la par `join.existingKeySecret` : sinon elle changerait à chaque rendu, et le principal refuserait le secondaire (« le principal connaît déjà preprod avec une autre clé »).

Un secondaire en pod garde l'image du chart : il ne suit pas les mises à jour du principal comme le fait un secondaire installé en service, et le pilotage depuis le principal n'y garde que « Analyser ». Montez-le avec le principal (`helm upgrade`, ou Flux qui suit `0.x` des deux côtés).

**Un dashboard par cluster** reste possible (deux principaux, chacun son chart) quand les clusters n'ont rien en commun : équipes, accès et alertes séparés, ou un réseau qui ne laisse pas un cluster joindre l'autre. Rien ne les relie alors ; un seul responsable de plateforme a deux dashboards à suivre.

Les nœuds eux-mêmes (paquets du système) restent l'affaire d'Argonis en service sur chacun, dans un cluster comme dans l'autre ; les nœuds d'un cluster secondaire s'enregistrent eux aussi auprès du principal (même jeton, `ARGONIS_CLUSTER_NAME` égal au `clusterName` de leur cluster).


### Gateway API

Quand le cluster a la Gateway API, Argonis suit chaque `HTTPRoute`, `GRPCRoute`, `TLSRoute` et `TCPRoute` : ses `parentRefs` jusqu'à l'écoute de la Gateway (port, protocole, nom), ses `backendRefs` jusqu'au Service et à ses pods, d'un espace de noms à l'autre si une `ReferenceGrant` le permet. La cible montre la preuve : `443->app.example.com (HTTPRoute web, Gateway publique)`. Une route que le contrôleur refuse (`Accepted: False`) n'ouvre rien. Les `IngressRoute` de Traefik sont lues de même. Le port affiché est celui de l'écoute (chez Traefik, celui de son point d'entrée).

Le contrôleur qui sert ces routes est tenu pour joignable d'Internet même si ses nœuds n'ont que des adresses privées : un répartiteur ou une redirection, invisible du cluster, est devant lui. Il est reconnu à son Service (créé pour la Gateway, à la même adresse, ou dont les pods portent le nom de la `gatewayClassName`). Une annotation de la Gateway tranche quand la déduction se trompe :

```sh
kubectl -n web annotate gateway publique argonis.io/exposition=internet
```

`internet` ouvre le contrôleur même sans route ; `interne` dit que les routes de cette Gateway ne sont pas sur Internet.

Il faut le droit de lister ces ressources : le chart le donne à partir de la 0.22. S'il manque, l'analyse le dit dans le dashboard, avec les ressources refusées.

## Sur un nœud : k3s, RKE2, k0s, MicroK8s, kubeadm

Installé en service (principal ou secondaire) sur un nœud **k3s**, **RKE2**, **k0s**, **MicroK8s** ou **kubeadm**, Argonis inventorie, en plus du système, les pods qui tournent **sur ce nœud**, sans réglage. Il détecte le kubeconfig de l'administrateur (nœud serveur) ou celui du kubelet (tout nœud) :

| Distribution | Kubeconfig (serveur, puis kubelet) | containerd | `ctr` |
| --- | --- | --- | --- |
| k3s | `/etc/rancher/k3s/k3s.yaml`, `/var/lib/rancher/k3s/agent/kubelet.kubeconfig` | `/run/k3s/containerd/containerd.sock` | `k3s ctr` |
| RKE2 | `/etc/rancher/rke2/rke2.yaml`, `/var/lib/rancher/rke2/agent/kubelet.kubeconfig` | `/run/k3s/containerd/containerd.sock` | `/var/lib/rancher/rke2/bin/ctr` |
| k0s | `/var/lib/k0s/pki/admin.conf`, `/var/lib/k0s/kubelet.conf` | `/run/k0s/containerd.sock` | `k0s ctr` |
| MicroK8s | `/var/snap/microk8s/current/credentials/client.config`, `…/kubelet.config` | `/var/snap/microk8s/common/run/containerd.sock` | `/snap/microk8s/current/bin/ctr` |
| kubeadm | `/etc/kubernetes/admin.conf`, `/etc/kubernetes/kubelet.conf` | `/run/containerd/containerd.sock` | `/usr/bin/ctr` |

- **Chaque nœud rapporte ses propres pods** (filtre `spec.nodeName`, nom lu dans le certificat du kubelet). Avec un Argonis par nœud, aucun pod n'est compté deux fois, les droits du kubelet suffisent sur un agent, et un nœud éteint n'emporte que ses pods. Un déploiement réparti sur trois nœuds est rapporté par chacun des trois, mais Projets et les gestes n'en font qu'une ligne et qu'une cible, avec la liste de ses nœuds (même cluster, espace de noms, charge, conteneur et image). Une image construite par vous se reconstruit par un seul geste pour tout le cluster. Un Job terminé ne compte plus ; un CronJob garde sa cible entre deux exécutions (état « scheduled »).
- **Les images sont exportées du containerd du nœud** par son `ctr` (`images export`, architecture du nœud) : c'est l'image qui tourne, sans réseau ni identifiants de registre, y compris une image importée à la main. Si l'export échoue, Argonis la télécharge depuis son registre, comme dans le cluster.
- Projet, charge de travail, exposition (Services `LoadBalancer` et `NodePort`, et Ingress) et origine sont lus comme dans le cluster. Docker peut tourner à côté : ses conteneurs s'ajoutent.
- **Nœud agent** : l'identité du kubelet lit pods et services, mais ni les Ingress, ni les routes de la Gateway API, ni les charges de travail. Sur un agent, un pod n'a donc pas d'exposition par elles, ni le projet ou le gestionnaire (Flux, Argo CD, Helm) posés seulement sur son Deployment ; le journal le rappelle au démarrage.
- **Plusieurs clusters** : chaque pod porte le nom de son cluster (`ARGONIS_CLUSTER_NAME`, sinon une identité tirée de son autorité de certification, `k8s-1a2b3c4d` : la même sur chaque nœud, stable quand on ajoute ou retire des serveurs ; réglez le nom pour l'afficher lisiblement). Dès que deux clusters sont connus, le projet d'un pod en est suivi (« boutique (prod-eu) ») : deux clusters aux mêmes espaces de noms ne se mélangent ni dans les projets ni dans les gestes. L'API donne `cluster` sur les cibles, les constats et les cibles des gestes.
- Si l'API du cluster ne répond pas, la liste des conteneurs de la machine, Docker compris, est gardée telle quelle jusqu'à son retour, avec un avertissement.

**Jamais compté deux fois.**

- Avec k3s lancé en `--docker`, les conteneurs des pods que Docker liste aussi sont gardés côté pod (par identifiant de conteneur, et le label `io.kubernetes.pod.uid` du kubelet pour les conteneurs « pause »).
- Si Argonis tourne déjà dans le cluster (chart Helm, qui lit tous les nœuds), le nœud lui laisse ses pods et le signale dans ses avertissements. Il faut pour cela un pod `app.kubernetes.io/name=argonis` lancé avec l'image officielle (`…/lightinn/argonis`, miroir compris) en mode cluster (`ARGONIS_KUBERNETES=true`) et, quand le nœud peut lire les liaisons RBAC (nœud serveur), un compte de service lié à un rôle de cluster. Un agent ne lit pas ces liaisons : il exige alors que ce pod soit dans l'espace de noms de la release (`argonis` par défaut, sinon `ARGONIS_CLUSTER_NAMESPACE`), pour qu'un locataire ne puisse pas faire taire les agents depuis son propre espace.
  - Un agent k3s ne voit pas ce pod : depuis Kubernetes 1.32, l'identité du kubelet ne liste que les pods de son propre nœud. Le principal, qui reçoit les deux inventaires, écarte alors du rapport de l'agent les pods qu'une autre machine appairée rapporte déjà, quand elle lit tout le même cluster depuis un pod (même nom de cluster, l'agent dans sa liste de nœuds, ni révoquée ni silencieuse). Un pod est le même s'il a le même cluster, le même espace de noms, la même charge de travail et le même conteneur. Un pod que le chart ne rapporte pas (espace de noms ignoré, droits restreints) reste à l'agent : une machine qui se dit lectrice du cluster ne fait disparaître que ce qu'elle rapporte elle-même. Un pod dont le chart n'a pas pu lire l'image, ou pas encore, reste aussi à l'agent, qui la lit par containerd : image absente du registre ou importée à la main (`k3s ctr images import`), registre privé sans `rbac.pullSecrets`. Il passe au chart au premier envoi de l'agent qui suit sa lecture ; une relecture ratée ensuite ne le rend pas à l'agent, le chart gardant son inventaire précédent. Le principal ne demande pas à l'agent les images des pods écartés, que l'agent n'analyse donc pas. Son hôte et ses conteneurs Docker restent, et la machine le dit (« 12 conteneurs de pods de ce nœud non comptés une seconde fois : Argonis les lit déjà dans un pod »). Les doublons partent au prochain envoi de l'agent ; l'historique les note une fois « cible retirée », pas « corrigée ». Chart révoqué ou silencieux depuis plus de trois intervalles : l'agent rapporte de nouveau ses pods.
- Sur un hôte Incus, le principal laisse le k3s d'une instance à son propre secondaire (`/etc/argonis/secondary.env`, sauf `ARGONIS_K3S=false`) tant que ce secondaire envoie. Silencieux depuis plus de trois intervalles (trois heures au moins), arrêté ou désappairé, le principal relit les pods lui-même et le signale.

**Composants de k3s et de RKE2.** k3s déploie lui-même coredns, traefik, metrics-server, local-path-provisioner et son répartiteur de charge (`svclb-*`, image `rancher/klipper-lb`) ; RKE2 ses charts `rke2-*`. Ils sont réécrits à chaque démarrage : changer leur image ou leur release ne tiendrait pas. Leurs failles se rangent donc sous le geste de k3s du cluster (« Mettre à jour k3s 1.33.1+k3s1 sur le cluster prod (3 nœuds) : corrige aussi traefik et coredns (12 failles) »), ou, quand aucun nœud n'envoie son inventaire (chart Helm seul, RKE2), sous « Monter k3s v1.33.1+k3s1 → v1.33.13+k3s1 du cluster prod (3 nœuds) : corrige traefik et coredns (12 failles) ». La version en place est la plus ancienne que la liste des nœuds donne pour leur kubelet ; la cible, la dernière de la branche du nœud le plus récent (les nœuds en retard s'alignent d'abord, aucun ne descend), lue une fois par jour aux serveurs de canaux de k3s et de RKE2 (`update.k3s.io`, `update.rke2.io`, ceux du script d'installation), sauf si le réglage « Vérifier s'il existe une version plus récente » est coupé. Le geste ne se propose que si la cible est plus récente : à jour, il disparaît et ses failles attendent un correctif. Une branche que k3s ne suit plus (il ne suit que les trois dernières) garde un geste vers la première branche suivie, une version mineure à la fois, sans commande qui en saute plusieurs. Plusieurs clusters à la même version ne font qu'un geste (« … des clusters preprod et prod »), et une décision prise dessus tombe quand une version plus récente paraît. Si la version en place ou la dernière publiée manque, Argonis ne peut pas évaluer le geste : « Donner la version de k3s du cluster prod », sans chiffre de failles corrigées, en entretien, avec la façon de la donner (le chart à jour liste les nœuds). Ils ne forment plus de geste d'image ni de chart. Ils sont reconnus sur preuve, jamais au seul espace de noms :

- par l'objet Addon de k3s qui a appliqué la charge de travail (label `objectset.rio.cattle.io/hash`, annotation `owner-gvk` « k3s.cattle.io/v1, Kind=Addon »), et seulement pour les manifestes livrés par k3s : un manifeste que vous déposez dans `/var/lib/rancher/k3s/server/manifests` reste à vous ;
- par le label du répartiteur (`svccontroller.k3s.cattle.io/svcname`) ;
- par le chart repackagé par k3s (`traefik-34.2.1_up34.2.0`) dans kube-system, ou un chart `rke2-*` ;
- sinon, dans kube-system seulement, par l'image de la distribution (`rancher/mirrored-*`, `rancher/local-path-provisioner`, `rancher/klipper-lb` pour k3s ; `rancher/hardened-*`, `rancher/rke2-*` pour RKE2). C'est ce qui les reconnaît sur un agent, qui ne lit pas les charges de travail. L'image n'est qu'un indice : RKE1 et les clusters créés par Rancher déploient les mêmes images `mirrored-*` (coredns, metrics-server, calico, flannel). Elle ne compte donc que si la distribution est prouvée dans le même cluster, par un composant reconnu sur preuve ou par le service k3s d'un de ses nœuds ; sinon le pod garde son geste d'image.

Un traefik que vous installez vous-même (chart d'origine) ou une image de `rancher/` hors de kube-system gardent leur geste.

`ARGONIS_K3S=false` coupe la détection (sur un nœud dont aucun chart ne lit les pods, À faire le signale) ; en `auto`, un nœud installé après Argonis est lu dès l'analyse suivante, lancée aussitôt ; `true` l'exige (erreur au démarrage si le nœud est illisible) et rapporte les pods même si Argonis tourne aussi dans le cluster. `ARGONIS_KUBE_IGNORE_NAMESPACES` vaut aussi ici. Un nœud sans Argonis n'est pas couvert : installez un secondaire sur chacun (`deploy/ansible` le fait).

**Nœuds sans Argonis.** Installé sur un nœud, Argonis ne lit que les pods de ce nœud : un nœud oublié est un angle mort silencieux. Un nœud serveur envoie donc aussi la liste de tous les nœuds du cluster, et le principal nomme ceux qu'aucun Argonis ne lit, dans la vue de flotte (« Cluster prod : 3 nœuds, 2 envoient ; worker-3 n'a pas d'Argonis : ses pods ne sont pas vus », avec la commande d'ajout d'un secondaire) et par un geste d'entretien « Installer Argonis sur worker-3, nœud du cluster prod ». Aucune règle RBAC n'est ajoutée pour cela :

- sur un nœud serveur, Argonis lit le cluster avec le kubeconfig d'administration (`/etc/rancher/k3s/k3s.yaml`, `rke2.yaml`, `admin.conf`), qui liste les nœuds ;
- sur un agent, il n'a que l'identité du kubelet, que l'autorisation Node limite à son propre objet Node (relevé sur k3s v1.33.1 : « cannot read all nodes, only its own Node object ») : il dit seulement quel nœud il lit. Un cluster sans nœud serveur équipé n'est donc pas vérifié ;
- le chart Helm lit les pods de tous les nœuds : son cluster n'a pas d'angle mort. Sa liste des nœuds (`list nodes`) ne sert qu'à la version de k3s de chacun.

**Non pris en charge** : un kubeconfig qui s'authentifie par un programme externe (`exec`, `auth-provider` : EKS, GKE, AKS) ; les nœuds sous **CRI-O** (OpenShift, certains kubeadm : pas de `ctr`, les images viennent alors du registre) ; `crictl` (il ne sait pas exporter une image) ; Talos (pas de service sur l'hôte) ; kind et minikube (le nœud est un conteneur : installez Argonis dans le cluster).

**Essais réels** ([essais-kubernetes.md](conception/essais-kubernetes.md)) : un plan de contrôle k3s, en serveur comme en agent, avec de vraies charges de travail, et l'export d'image par le `ctr` de k3s contre un vrai containerd. Le contrôleur k0s est aussi essayé. Les autres chemins (worker k0s, RKE2, MicroK8s, kubeadm) viennent de leur documentation et sont testés sur des arborescences factices.
