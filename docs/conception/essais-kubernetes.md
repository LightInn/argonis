# Essais réels : nœuds Kubernetes

Les tests unitaires de `internal/kube` simulent l'API et `ctr`. Trois essais, sautés par défaut, rejouent les mêmes chemins contre de vrais composants. Ils ne demandent ni privilèges ni installation : tout tourne dans des conteneurs Docker non privilégiés ou sous l'utilisateur courant, et s'efface à la fin.

Première série : le 20 décembre 2026, avec k3s v1.33.1+k3s1, k0s v1.33.1+k0s.0 et containerd v2.4.3.

## 1. Export d'image par `ctr` (`TestCtrExportReal`)

Un containerd lancé par l'utilisateur, sans privilèges : il sert le magasin d'images (import, export) et ne lance aucun conteneur.

```sh
S=$(mktemp -d)
cat > $S/config.toml <<EOF
version = 3
root = "$S/root"
state = "$S/state"
[grpc]
  address = "$S/c.sock"
  uid = $(id -u)
  gid = $(id -g)
[ttrpc]
  address = "$S/c.sock.ttrpc"
  uid = $(id -u)
  gid = $(id -g)
[debug]
  address = ""
EOF
containerd --config $S/config.toml &
ARGONIS_TEST_CONTAINERD=$S/c.sock go test ./internal/kube -run TestCtrExportReal -v
```

Le test reproduit ce que le CRI laisse dans l'espace `k8s.io` après un pull :
- un index multi-architecture dont seul le contenu d'amd64 est présent ;
- nommé par son tag, par son condensat et par son identifiant `sha256:<config>`.

Il exporte l'image sous les trois formes que prend `imageID` (`docker-pullable://…@sha256:`, `…@sha256:` et `sha256:`), puis vérifie que l'archive se lit et qu'elle est bien celle d'amd64.

`ARGONIS_TEST_CTR` choisit le `ctr`. Avec celui de k3s, lancé depuis son image :

```sh
cat > $S/k3s-ctr <<EOF
#!/bin/sh
exec docker run --rm --user $(id -u):$(id -g) -v $S:$S -v /tmp:/tmp --entrypoint /bin/ctr rancher/k3s:v1.33.1-k3s1 "\$@"
EOF
chmod +x $S/k3s-ctr
ARGONIS_TEST_CTR=$S/k3s-ctr ARGONIS_TEST_CONTAINERD=$S/c.sock go test ./internal/kube -run TestCtrExportReal -v
```

Résultats :

| `ctr` | Version | Résultat |
| --- | --- | --- |
| `ctr` du poste | containerd v2.4.3 | les trois formes passent |
| lien `ctr` de l'image k3s | v2.0.5-k3s1 | les trois formes passent |

**Contredit par le réel, et corrigé.**
- Dans l'image k3s, `/bin/k3s ctr …` échoue avec « No help topic for 'ctr' ». Le binaire de l'image est le binaire interne : il ne connaît pas la sous-commande, que seule l'enveloppe installée par `get.k3s.io` fournit.
- Ce cas touche les nœuds k3d et k3s en conteneur.
- Correction : Argonis essaie dans l'ordre les commandes trouvées (`k3s ctr`, puis les liens `/usr/local/bin/ctr` et `/bin/ctr`), et retient la première qui marche.

## 2. Nœud k3s, serveur et agent (`TestLocalK3sReal`)

Un plan de contrôle k3s dans un conteneur **non privilégié**. `--disable-agent` : pas de kubelet ni de containerd, donc aucun privilège nécessaire.

```sh
docker run -d --name argonis-essai-k3s --tmpfs /run --tmpfs /var/run -p 127.0.0.1:16443:6443 \
  rancher/k3s:v1.33.1-k3s1 server --disable-agent \
  --disable=traefik,metrics-server,local-storage,coredns --node-name essai-srv
```

Le serveur écrit quand même le dossier `agent/` du nœud. On y trouve le kubeconfig du kubelet et `client-kubelet.crt`, avec sa chaîne : `system:node:essai-srv` suivi de l'autorité.

On crée ensuite de vraies charges de travail, dans `boutique` sauf mention contraire :
- un Deployment à 3 réplicas, avec son Service et son Ingress ;
- un StatefulSet à 2 pods ;
- un DaemonSet dans `kube-system` ;
- un Job ;
- un Deployment placé sur un autre nœud.

Faute de kubelet, l'état des pods est posé par la sous-ressource `status`, comme le ferait le kubelet :
- `Running`, `containerID` en `containerd://…` et `imageID` en `docker.io/…@sha256:…` ;
- `Succeeded` pour le pod du Job.

Les manifestes et le script d'état sont reproduits ci-dessous.

On copie enfin `etc/rancher/k3s/k3s.yaml` et `var/lib/rancher/k3s/agent/` dans une racine factice, en ne changeant que le port de l'API (6443 devient 16443) :

```sh
R=$(mktemp -d); mkdir -p $R/etc/rancher $R/var/lib/rancher/k3s
docker cp argonis-essai-k3s:/etc/rancher/k3s $R/etc/rancher/
docker cp argonis-essai-k3s:/var/lib/rancher/k3s/agent $R/var/lib/rancher/k3s/
sed -i 's#https://127.0.0.1:6443#https://127.0.0.1:16443#' $R/etc/rancher/k3s/k3s.yaml $R/var/lib/rancher/k3s/agent/*.kubeconfig
ARGONIS_TEST_K3S_ROOT=$R go test ./internal/kube -run TestLocalK3sReal -v
```

Résultats, identiques en mode serveur (`k3s.yaml`) et en mode agent (seulement `kubelet.kubeconfig`, avec l'identité du kubelet) :
- les chemins de la table `Distros` pour k3s sont les vrais, et le nom du nœud est lu dans le certificat du kubelet ;
- il y a une cible par charge de travail : `boutique/web` (3 conteneurs), `boutique/db` (2) et `kube-system/journaux` ;
- le pod du Job terminé et celui de l'autre nœud sont écartés ;
- l'identité du kubelet liste bien les pods du nœud (autorisation Node). Elle ne lit pas les Ingress : l'exposition manque sur l'agent, comme prévu ;
- l'identité du cluster est la même vue du `k3s.yaml`, de `agent/server-ca.crt` et du `kube-root-ca.crt` monté dans les pods : `k8s-76ae2edf` dans cet essai. Le chart (dans un pod) et les nœuds nomment donc pareil le même cluster.

## 3. Contrôleur k0s (`TestLocalK0sReal`)

```sh
docker run -d --name argonis-essai-k0s --tmpfs /run -p 127.0.0.1:26443:6443 \
  docker.io/k0sproject/k0s:v1.33.1-k0s.0 k0s controller
R=$(mktemp -d); mkdir -p $R/var/lib/k0s/pki
docker cp argonis-essai-k0s:/var/lib/k0s/pki/admin.conf $R/var/lib/k0s/pki/
sed -i 's#https://localhost:6443#https://localhost:26443#' $R/var/lib/k0s/pki/admin.conf
ARGONIS_TEST_K0S_ROOT=$R go test ./internal/kube -run TestLocalK0sReal -v
```

Résultat : `/var/lib/k0s/pki/admin.conf` est le vrai chemin. Il est détecté et le cluster répond. Le binaire est `/usr/local/bin/k0s`, et `k0s ctr` existe.

## 4. Le chart Helm dans le cluster k3s (`TestInClusterRBACReal`)

`helm` vient de l'image du contrôleur Helm de k3s (`rancher/klipper-helm:v0.9.5-build20250306`), sans rien installer sur le poste. Le rendu est validé par l'API du k3s de l'essai, puis le compte de service et le rôle du chart sont créés pour de vrai, et le client du collecteur lit le cluster avec leur jeton :

```sh
H() { docker run --rm -v $PWD/deploy/helm/argonis:/chart:ro --entrypoint helm rancher/klipper-helm:v0.9.5-build20250306 "$@"; }
H lint /chart && H lint /chart --set secondaries.enabled=true
H template argonis /chart -n argonis --set secondaries.enabled=true > rendu.yaml
docker exec -i argonis-essai-k3s kubectl apply --dry-run=server -f - < rendu.yaml
docker exec -i argonis-essai-k3s kubectl apply -f - < rendu.yaml   # compte, rôle, liaison
docker exec argonis-essai-k3s kubectl -n argonis create token argonis > token
docker exec argonis-essai-k3s cat /var/lib/rancher/k3s/server/tls/server-ca.crt > ca.crt
ARGONIS_TEST_INCLUSTER=1 ARGONIS_KUBE_API=https://127.0.0.1:16443 ARGONIS_KUBE_TOKEN_FILE=$PWD/token \
  ARGONIS_KUBE_CA_FILE=$PWD/ca.crt go test ./internal/kube -run TestInClusterRBACReal -v
```

Un CronJob `sauvegarde` (une exécution par minute, suspendu après deux) est ajouté à l'espace `boutique`. Ses pods sont liés au nœud puis terminés par la sous-ressource `status`, comme pour les autres pods.

Résultats :

- **droits minimaux** : des listes de pods, services, Ingress, Deployments, StatefulSets et DaemonSets suffisent (le `get` sur les pods et les services a été retiré du rôle). Les nœuds, les secrets, les ConfigMaps et la lecture d'un pod isolé sont refusés (403) ;
- **charges de travail** : `boutique/web` (Deployment, 3 réplicas, exposé par son Ingress) et `boutique/db` (StatefulSet, 2 réplicas) sont une cible chacun ;
- **Job terminé** : le pod `migration` (Succeeded) ne fait pas de cible ;
- **CronJob entre deux exécutions** : `boutique/sauvegarde` reste une cible, à l'état `scheduled`, sans processus rattaché, avec la charge `CronJob/sauvegarde`.

`rbac.pullSecrets` (rendu avec `--set "rbac.pullSecrets={boutique/harbor}"`, trois secrets dans `boutique`) : `kubectl auth can-i --as=system:serviceaccount:argonis:argonis` répond oui pour `get secret/harbor`, non pour `regcred` et `autre` du même espace, non pour `list secrets`, non pour un `harbor` d'un autre espace. Une entrée sans « / » fait échouer le rendu avec un message.

Pas essayé : le pod du chart lui-même (sans kubelet, rien ne démarre), donc ni le volume `local-path` ni la réception des secondaires sur l'adresse du service.

## 5. Les composants de k3s (`TestK3sComponentsReal`)

Le 21 décembre 2026, le même plan de contrôle k3s v1.33.1+k3s1, mais **sans** `--disable` : k3s déploie lui-même coredns, local-path-provisioner et metrics-server (manifestes de `server/manifests`), et crée le HelmChart de traefik.

```sh
docker run -d --name argonis-essai-k3s --tmpfs /run --tmpfs /var/run -p 127.0.0.1:16443:6443 \
  rancher/k3s:v1.33.1-k3s1 server --disable-agent --node-name essai-srv
```

Sans kubelet, le Job `helm-install-traefik` ne démarre pas. Le chart est donc installé comme ce Job le ferait : même archive (`/var/lib/rancher/k3s/server/static/charts`), mêmes valeurs (`valuesContent` du HelmChart), et le `helm` de `rancher/klipper-helm` :

```sh
docker cp argonis-essai-k3s:/var/lib/rancher/k3s/server/static/charts $S/
docker exec argonis-essai-k3s kubectl -n kube-system get helmchart traefik -o jsonpath='{.spec.valuesContent}' > $S/values.yaml
H() { docker run --rm --network host -v $S:/w -e KUBECONFIG=/w/kc --entrypoint helm rancher/klipper-helm:v0.9.5-build20250306 "$@"; }
H install traefik-crd /w/charts/traefik-crd-34.2.1+up34.2.0.tgz -n kube-system
H install traefik /w/charts/traefik-34.2.1+up34.2.0.tgz -n kube-system -f /w/values.yaml
```

Le nœud `essai-srv` est déclaré, les pods des composants y sont liés et leur état posé comme en section 2 ; le DaemonSet `svclb-traefik-*` du répartiteur de k3s apparaît alors, et son pod est lié de même. La racine est copiée comme en section 2 :

```sh
ARGONIS_TEST_K3S_COMPONENTS=$R go test ./internal/collector -run TestK3sComponentsReal -v
```

**Ce que portent les composants** :

| Composant | Image | Preuve |
| --- | --- | --- |
| coredns | `rancher/mirrored-coredns-coredns:1.12.1` | Addon : label `objectset.rio.cattle.io/hash`, annotation `owner-gvk` « k3s.cattle.io/v1, Kind=Addon », `owner-name` `coredns` |
| local-path-provisioner | `rancher/local-path-provisioner:v0.0.31` (pas `mirrored`) | Addon `local-storage` |
| metrics-server | `rancher/mirrored-metrics-server:v0.7.2` | Addon `metrics-server-deployment` |
| traefik | `rancher/mirrored-library-traefik:3.3.6` | release Helm ordinaire : chart `traefik-34.2.1_up34.2.0`, aucun lien de propriété vers le HelmChart |
| svclb-traefik | `rancher/klipper-lb:v0.4.13` | label `svccontroller.k3s.cattle.io/svcname` (pod et DaemonSet) |

Les preuves de l'Addon sont sur le Deployment, **pas sur le pod**.

**Avant cette version**, Argonis proposait :
- pour coredns, local-path et metrics-server : `kubectl set image` ;
- pour traefik : « Mettre à jour le chart Helm traefik (release kube-system/traefik-kube-system) », avec `helm upgrade traefik-kube-system …`.

Ces gestes ne tenaient pas, et le dernier visait une release qui n'existe pas. Le chart traefik écrit en effet `app.kubernetes.io/instance` sous la forme `<release>-<espace>`, et seule l'annotation `meta.helm.sh/release-name` donne le nom de la release.

**Résultats**, identiques en mode serveur et en mode agent (seulement le kubeconfig du kubelet, qui ne lit pas les charges de travail) :
- les cinq composants sont reconnus, avec Manager `k3s` et Release le nom du composant ;
- sur l'agent, coredns, local-path et metrics-server le sont à leur image, traefik à son chart et svclb au label de son pod. L'image n'étant qu'un indice (RKE1 déploie les mêmes), le principal ne la retient que corroborée par le service k3s du nœud, ou par un composant reconnu sur preuve dans le cluster.

## 6. Les nœuds du cluster (`TestKubeClusterReal`)

Question : quelle identité peut lister les nœuds du cluster, pour nommer ceux qui n'ont pas d'Argonis ? Même serveur k3s v1.33.1+k3s1 que la section 5 ; deux objets Node de plus (`ag1`, `worker-3`), créés avec `kubectl apply`, en plus de `essai-srv`.

```sh
ARGONIS_TEST_K3S_NODES=/chemin/racine go test ./internal/collector -run TestKubeClusterReal -v
```

`kubectl auth can-i list nodes --as …` :

| Identité | `list nodes` |
|---|---|
| administrateur du serveur (`/etc/rancher/k3s/k3s.yaml`) | oui |
| kubelet `system:node:essai-srv` (agent) | non : « node 'essai-srv' cannot read all nodes, only its own Node object » |
| compte du chart `system:serviceaccount:argonis:argonis` | non |

**Résultats** :
- en mode serveur, Argonis rapporte `kube{cluster, node: essai-srv, nodes: [ag1, essai-srv, worker-3]}` ;
- en mode agent, seulement `node: essai-srv`.

Aucune règle RBAC n'est donc ajoutée au chart, qui lit les pods de tous les nœuds sans angle mort.

## Ce qui n'a pas pu être essayé ici

- **Un kubelet et un containerd de k3s qui tournent pour de vrai** : socket `/run/k3s/containerd/containerd.sock`, `ctr` du nœud contre les images réellement tirées par le CRI. Il faut un conteneur privilégié (k3d, kind) ou une machine dédiée.
- **L'enveloppe `k3s ctr` du binaire installé sur un hôte.** Le binaire officiel de la release (v1.33.1+k3s1, somme vérifiée) a été téléchargé, mais l'exécuter a été refusé par le mode automatique de la session. Le cas est couvert par le repli décrit plus haut.
- **Le worker k0s** (`kubelet.conf`, certificat du kubelet, `/run/k0s/containerd.sock`), qui demande des privilèges.
- **RKE2, MicroK8s et kubeadm** : RKE2 n'a pas d'image autonome (ses charts `rke2-*` et ses images `rancher/hardened-*` sont reconnus d'après sa documentation), MicroK8s passe par snap, et kubeadm demande un nœud privilégié (kind). Leurs chemins restent ceux de leur documentation, testés sur des arborescences factices.

## Annexe : manifestes de l'essai k3s

```yaml
apiVersion: v1
kind: Node
metadata: {name: essai-srv, labels: {node-role.kubernetes.io/control-plane: "true"}}
---
apiVersion: v1
kind: Node
metadata: {name: essai-autre}
---
apiVersion: v1
kind: Namespace
metadata: {name: boutique}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: boutique, labels: {app.kubernetes.io/part-of: boutique}}
spec:
  replicas: 3
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web, app.kubernetes.io/part-of: boutique}}
    spec: {nodeName: essai-srv, containers: [{name: web, image: "nginx:1.27"}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ailleurs, namespace: boutique}
spec:
  replicas: 1
  selector: {matchLabels: {app: ailleurs}}
  template:
    metadata: {labels: {app: ailleurs}}
    spec: {nodeName: essai-autre, containers: [{name: x, image: "redis:7"}]}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: boutique}
spec:
  replicas: 2
  serviceName: db
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}}
    spec: {nodeName: essai-srv, containers: [{name: pg, image: "postgres:16"}]}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: journaux, namespace: kube-system}
spec:
  selector: {matchLabels: {app: journaux}}
  template:
    metadata: {labels: {app: journaux}}
    spec: {containers: [{name: fluent, image: "fluent/fluent-bit:3.0"}]}
---
apiVersion: batch/v1
kind: Job
metadata: {name: migration, namespace: boutique}
spec:
  template:
    spec: {nodeName: essai-srv, restartPolicy: Never, containers: [{name: m, image: "ghcr.io/moi/migr:1"}]}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: boutique}
spec: {selector: {app: web}, ports: [{port: 80}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: boutique}
spec:
  rules:
  - host: boutique.example.com
    http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}
```

Le script qui suit pose l'état des pods du nœud, comme un kubelet, et lie un pod du DaemonSet au nœud. Il se lance dans le conteneur (`docker exec argonis-essai-k3s sh /statut.sh`), deux fois, car le StatefulSet ne crée `db-1` qu'une fois `db-0` prêt :

```sh
ds=$(kubectl -n kube-system get pods -l app=journaux -o jsonpath='{.items[0].metadata.name}')
kubectl create --raw "/api/v1/namespaces/kube-system/pods/$ds/binding" -f - <<J || true
{"apiVersion":"v1","kind":"Binding","metadata":{"name":"$ds"},"target":{"apiVersion":"v1","kind":"Node","name":"essai-srv"}}
J
kubectl get pods -A --field-selector spec.nodeName=essai-srv \
  -o jsonpath='{range .items[*]}{.metadata.namespace} {.metadata.name} {.spec.containers[0].name} {.spec.containers[0].image}{"\n"}{end}' |
while read ns name c img; do
  repo=$img; case $repo in *.*/*) ;; */*) repo=docker.io/$repo ;; *) repo=docker.io/library/$repo ;; esac; repo=${repo%:*}
  dig=$(printf %s "$img" | sha256sum | cut -c1-64); cid=$(printf %s "$ns/$name" | sha256sum | cut -c1-64)
  case $name in migration-*) phase=Succeeded; state='"terminated":{"exitCode":0}'; ready=False ;;
                *) phase=Running; state='"running":{}'; ready=True ;; esac
  kubectl -n $ns patch pod $name --subresource=status --type=merge -p "{\"status\":{\"phase\":\"$phase\",
    \"conditions\":[{\"type\":\"Ready\",\"status\":\"$ready\"}],\"containerStatuses\":[{\"name\":\"$c\",\"image\":\"$img\",
    \"imageID\":\"$repo@sha256:$dig\",\"containerID\":\"containerd://$cid\",\"ready\":true,\"restartCount\":0,\"state\":{$state}}]}}"
done
```

Nettoyage : `docker rm -f argonis-essai-k3s argonis-essai-k0s`, `docker rmi rancher/k3s:v1.33.1-k3s1 k0sproject/k0s:v1.33.1-k0s.0`, arrêter le containerd de l'utilisateur et supprimer `$S`.
