# Banc k3s réel dans Docker

Un vrai cluster k3s de trois nœuds, un registre privé avec mot de passe, et Argonis dans les trois
configurations que décrit `docs/kubernetes.md` :
- en service sur le nœud serveur ;
- par le chart ;
- par le chart avec le nœud serveur en secondaire.

Le banc éprouve ce que les tests ne peuvent que simuler :
- la liste des nœuds envoyée par un nœud serveur, et le geste « nœuds sans Argonis » ;
- les composants de k3s rangés sous le geste de k3s ;
- `registries.yaml` vers un registre privé ;
- `rbac.pullSecrets`.

Il faut Docker (conteneurs privilégiés : k3s lance containerd dedans), Go (pour le fichier
htpasswd du registre) et un accès réseau :
- Docker Hub pour `rancher/k3s`, `registry:2` et `alpine` ;
- ghcr.io pour `argonis` ;
- OSV.dev et endoflife.date, comme en production.

Rien n'est installé sur la machine. Tout ce que le banc crée porte l'étiquette `argonis.banc=k3s`
et un nom en `argonis-banc-` : conteneurs, volumes et réseau. `down` ne retire que cela.

## Déroulé

```sh
tools/k3s-banc/banc.sh up                 # registre, srv-1, agent-1, agent-2, deux images privées
tools/k3s-banc/banc.sh noeud              # Argonis v0.17.0 en service sur srv-1 : http://127.0.0.1:8610
tools/k3s-banc/banc.sh registries         # identifiants dans registries.yaml des nœuds, k3s relancé
tools/k3s-banc/banc.sh analyse noeud
tools/k3s-banc/banc.sh chart              # le chart du dépôt, sans rbac.pullSecrets : http://127.0.0.1:8611
tools/k3s-banc/banc.sh pullsecrets        # rbac.pullSecrets=[boutique/regcred] (ajouter « relance » pour relancer le pod)
tools/k3s-banc/banc.sh analyse chart
tools/k3s-banc/banc.sh secondaire         # srv-1 devient secondaire du chart
tools/k3s-banc/banc.sh down
```

Deux clusters, un dashboard (docs/kubernetes.md, « Plusieurs clusters ») :

```sh
export BANC_DIR=~/.cache/argonis-k3s-banc  # /tmp est souvent en mémoire
tools/k3s-banc/banc.sh up
tools/k3s-banc/banc.sh preprod            # second cluster : pp-1, catalogue/api privé sans imagePullSecrets
tools/k3s-banc/banc.sh image              # Argonis construit depuis ce dépôt, chargé dans tous les nœuds
tools/k3s-banc/banc.sh principal          # chart principal : réception en NodePort 31415, registry.existingSecret
tools/k3s-banc/banc.sh secondaire-cluster # chart en mode=secondaire dans preprod, jeton pris au dashboard du principal
tools/k3s-banc/banc.sh down
```

**Accès.** Le compte du dashboard est `argonis`. Son mot de passe est dans
`$BANC_DIR/ui-password`, par défaut `/tmp/argonis-k3s-banc`. `banc.sh kubectl …` passe une
commande au cluster.

**Variables :**
- `K3S_IMAGE` (`rancher/k3s:v1.35.0-k3s1`, une branche maintenue mais en retard) ;
- `ARGONIS_IMAGE` (`ghcr.io/lightinn/argonis:v0.17.0`, d'où vient aussi le binaire du nœud) ;
- `REG_PORT` (8618), `UI_NOEUD` (8610), `UI_CHART` (8611).

## Ce qui est en place

| Élément | Détail |
|---|---|
| Réseau | `argonis-banc-k3s`, 172.29.77.0/24 |
| Registre | `172.29.77.10:5000`, compte `banc`. Adresse privée (RFC 1918) : le registre est servi en http, que k3s atteint par un miroir de `registries.yaml` et Argonis directement |
| `boutique/web` | alpine 3.18.0, sur srv-1, sans `imagePullSecrets` : il ne tourne qu'une fois `registries.yaml` complété |
| `boutique/api` | alpine 3.19.0, sur agent-1, avec `imagePullSecrets: regcred` |
| Nœuds | lancés sous les noms `k3s-server` et `k3s-agent`, comme une installation par get.k3s.io. Lancé sous `/bin/k3s`, le service k3s n'est pas reconnu, et le geste retombe sur « Monter k3s » |
| Chart | installé par le contrôleur Helm de k3s (objet `HelmChart` avec `chartContent`), sans `helm` sur la machine |

## Ce qu'on doit voir

1. **Après `noeud` :**
   - Projets dit « Cluster banc : 3 nœuds, 1 envoie ; agent-1 et agent-2 n'ont pas d'Argonis ».
   - À faire propose « Mettre à jour k3s 1.35.0+k3s1 → … sur le cluster banc : corrige aussi
     local-path-provisioner, coredns… ».
   - `boutique/web` ne tourne pas encore (ImagePullBackOff).
2. **Après `registries` :** `boutique/web` tourne. Il est exporté du containerd de srv-1, analysé
   et classé « développé par vous ».
3. **Après `chart` :** « 2 images de 172.29.77.10:5000 non analysées : accès refusé », et
   l'Aperçu dit « 2 cibles non lues ». Le service sur srv-1 laisse ses pods au chart.
4. **Après `pullsecrets relance` :** les deux images sont analysées. `boutique/web` l'est avec
   l'identifiant vu sur `boutique/api`, puisque c'est le même registre.
5. **Après `secondaire` :** sur le chart, le geste de k3s connaît la version de srv-1, et aucun
   geste « nœuds sans Argonis » n'apparaît : le chart lit tout le cluster.
6. **Deux clusters (`principal` puis `secondaire-cluster`) :**
   - Le jeton d'ajout du principal donne la commande `helm` du secondaire, avec l'adresse
     `https://172.29.77.11:31415` (NodePort), et non la ClusterIP.
   - Le pod de preprod s'enregistre (« secondaire enregistré auprès du principal ») puis envoie
     son cluster ; recréé, il reprend sans nouvel enregistrement.
   - Projets montre « principal · cluster banc » et « secondaire · cluster preprod ».
   - Les images privées des deux clusters sont analysées par le compte du registre
     (`registry.existingSecret`), sans `rbac.pullSecrets` ni `imagePullSecrets`.
   - Sans Argonis sur les nœuds, le geste de k3s dit la version lue dans la liste des nœuds.
7. **Version de k3s (issue 42), après `principal` et `secondaire-cluster` :** les deux clusters
   sont en `v1.35.0+k3s1`, sans Argonis sur leurs nœuds. Le collecteur lit les canaux de k3s
   (`update.k3s.io`) une fois par jour, ou sur « Vérifier maintenant » (Réglages, Version) ; le
   plan montre alors un seul geste « Monter k3s v1.35.0+k3s1 → v1.35.<dernière>+k3s1 des
   clusters banc et preprod ». Sans accès à Internet, ou réglage coupé : « k3s v1.35.0+k3s1 des
   clusters banc et preprod : dernière version publiée inconnue », sans chiffre de failles.
