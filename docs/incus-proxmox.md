# Incus et Proxmox

Installé sur l'hôte, le collecteur suit aussi les machines qu'il porte : instances Incus (et les clusters k3s qu'elles portent), conteneurs LXC d'un nœud Proxmox VE. Chacune apparaît comme une machine à part.

## Hôte Incus : VM, conteneurs et k3s dans les VM

Sur un hôte Incus, le collecteur détecte le socket (`/var/lib/incus/unix.socket`, ou `ARGONIS_INCUS_SOCKET`). Il inventorie chaque instance **démarrée**, de **tous les projets Incus**, comme une machine à part (`hôte.instance`, ou `hôte.projet.instance` hors du projet `default`) :

- les **paquets du système** de la VM ou du conteneur, lus dans l'instance par l'API Incus (bases dpkg, apk, rpm : rien n'est installé dedans, et rien n'y est exécuté pour l'inventaire ; l'agent Incus doit tourner dans les VM). Une seule commande est lancée dans une VM, pour le [contrôle d'intrusion](intrusions.md#un-cluster-k3s-dans-des-vm-argonis-dans-le-cluster) : `cat /proc/net/tcp` (et `tcp6`, `udp`, `udp6`), par l'agent, pour lire ses ports en écoute. Les liens symboliques sont suivis comme dans l'instance (`/etc/os-release` est un lien sur Debian et Alpine), sans en sortir ;
- les **services** du conteneur (bases de données, serveurs web, SSH) et leurs ports, lus depuis l'hôte dans son `/proc` à lui : les processus de l'espace de montage du processus init du conteneur (son cgroup doit nommer l'instance), les sockets de son espace réseau. Le `/proc` de l'instance n'est pas lu, son root pourrait le recouvrir. Ses fichiers (configurations, sauvegardes, mises à jour automatiques) se lisent sous sa racine : liens suivis comme dans l'instance, sans en sortir, fichiers ordinaires seulement (une FIFO ne bloque rien) et de taille bornée. Ceux d'une VM ne se lisent pas d'ici : leur état reste inconnu, jamais pris à l'hôte ;
- si l'instance porte un **cluster k3s** (`/etc/rancher/k3s/k3s.yaml` présent), les images exécutées par ses pods. Les pods sont regroupés par **projet** (`app.kubernetes.io/part-of`, Argo CD, Flux, Helm, sinon l'espace de noms) ; les espaces de noms système (`kube-system`…) vont dans « Plateforme Kubernetes ». Le collecteur joint l'API du cluster à l'adresse IP de la VM (port 6443) avec le certificat du kubeconfig. Le `registries.yaml` de k3s est lu dans la VM de la même façon, pour les registres privés.

Une instance arrêtée ou supprimée disparaît de la liste au tour suivant, ses failles avec elle. Le contrôle d'intrusion lit aussi les instances démarrées ([Détecter une intrusion](intrusions.md)).

Réglages : `ARGONIS_INCUS=auto|true|false`, `ARGONIS_INCUS_PROJECT` (vide : tous les projets ; un nom : ce projet seulement).

Limites : sur le principal seulement. Les conteneurs **Docker** lancés *dans* une VM ne sont pas visibles par l'API Incus : installez-y un secondaire ([Plusieurs machines](plusieurs-machines.md)) ; le principal lui laisse alors aussi le k3s de l'instance ([détail](kubernetes.md#sur-un-nœud--k3s-rke2-k0s-microk8s-kubeadm)).

## Nœud Proxmox VE : conteneurs LXC et VM

Installé en service systemd sur un nœud Proxmox VE, le collecteur lit la liste des invités **du nœud local** par l'API de Proxmox, en lecture seule. Créez un jeton dédié, sans séparation de privilèges ou avec le rôle *PVEAuditor* sur `/` :

```sh
pveum user add argonis@pve
pveum acl modify / --users argonis@pve --roles PVEAuditor
pveum user token add argonis@pve lecture --privsep 0
```

Puis donnez-le au collecteur : réglage « Proxmox : jeton d'API » du dashboard (`connectors.proxmox_token`), ou `ARGONIS_PROXMOX_TOKEN=argonis@pve!lecture=<secret>` dans `/etc/argonis/collector.env`.

Le certificat de l'API doit être signé par l'autorité de la grappe (`/etc/pve/pve-root-ca.pem`) ou être exactement celui du nœud (`/etc/pve/local/pveproxy-ssl.pem`, certificat ACME ou importé). L'adresse est `https://127.0.0.1:8006` par défaut (`ARGONIS_PROXMOX_URL`). Le nœud visé est celui dont le nom est dans `/etc/hostname` (sous `ARGONIS_HOST_ROOT`).

- Chaque **conteneur LXC démarré** devient une machine à part (`nœud.nom`, ou `nœud.ct101` sans nom). Les **paquets de son système** (bases dpkg, apk, rpm) sont lus depuis le nœud dans son système de fichiers (`/proc/<pid>/root` quand le cgroup de ce processus est bien `lxc/<vmid>`, sinon `/var/lib/lxc/<vmid>/rootfs`), sans rien exécuter dedans. Ses services et leurs ports se lisent comme pour Incus, dans le `/proc` du nœud rapporté à ce processus init ; sans lui, ils restent inconnus. La lecture est confinée à la racine du conteneur : un lien symbolique est suivi comme dans le conteneur (une cible absolue part de sa racine, « .. » s'y arrête), une base de plus de 256 Mio ou qui n'est pas un fichier ordinaire est ignorée. La mise à jour proposée se lance depuis le nœud (`pct exec <vmid> -- …`).
- Une **VM démarrée** ne se lit pas de l'extérieur : un seul avertissement par tour liste celles où installer un secondaire (`argonis secondary join …`). Une VM en sort dès qu'un secondaire portant son nom envoie ses inventaires, ou si elle est exclue (`connectors.proxmox_ignore`, `ARGONIS_PROXMOX_IGNORE` : pare-feu, routeur, Windows…, par numéro ou par nom).

Un invité arrêté ou supprimé disparaît au tour suivant. `ARGONIS_PROXMOX=false` coupe la source ; `true` signale un nœud introuvable ; `auto` (défaut) l'active quand `/etc/pve` est présent et un jeton donné.

## Un instantané avant chaque geste

Les gestes d'une instance Incus ou d'un conteneur Proxmox (mise à jour des paquets ou du noyau, redémarrage de services ou de la machine) se lancent depuis l'hôte, et commencent par un instantané daté du jour. La commande à copier le prend d'abord ; la suite ne part que s'il existe. Un instantané du jour déjà pris est gardé : un second geste sur la même instance, ou une nouvelle tentative, ne bute pas sur le nom, et le point de retour reste l'état d'avant le premier geste.

```sh
incus snapshot show web1 avant-argonis-2026-12-21 >/dev/null 2>&1 || incus snapshot create web1 avant-argonis-2026-12-21 && incus exec web1 -- sh -c 'apt update && apt upgrade -y'
pct listsnapshot 105 | grep -qw avant-argonis-2026-12-21 || pct snapshot 105 avant-argonis-2026-12-21 && pct exec 105 -- sh -c 'apt update && apt upgrade -y'
```

La commande se colle telle quelle dans sh, bash, zsh et fish : `||` et `&&` y ont la même priorité et se lisent de gauche à droite, « (instantané déjà là, ou pris) et ensuite le geste ». Aucune forme propre à bash (groupement `{ …; }`, `$( )` hors d'un `sh -c '…'`, `&>`, `export A=b`) : fish 4.0, celui de Debian 13, les refuse.

La dernière étape dit comment revenir en arrière, **seulement si le geste a mal tourné** : tout ce qui a été écrit dans l'instance depuis l'instantané (base, fichiers) est perdu, et les failles corrigées reviennent. Sinon, supprimez l'instantané une fois le geste validé : il occupe le stockage de l'instance.

| | Revenir en arrière | Supprimer l'instantané |
|---|---|---|
| Incus | `incus snapshot restore web1 avant-argonis-2026-12-21` | `incus snapshot delete web1 avant-argonis-2026-12-21` |
| Proxmox | `pct rollback 105 avant-argonis-2026-12-21 --start 1` | `pct delsnapshot 105 avant-argonis-2026-12-21` |

Hors du projet Incus `default`, `--project <projet>` est ajouté. La forme `incus snapshot create|restore` est celle d'Incus depuis sa première version (l'ancienne `lxc snapshot` de LXD ne s'applique pas). Sur Proxmox, `--start 1` redémarre le conteneur après le retour (Proxmox VE 7.3 et plus ; avant, l'omettre et lancer `pct start 105`). Un stockage Proxmox sans instantané (répertoire, LVM non fin) refuse `pct snapshot`, et la commande s'arrête là sans rien changer : sauvegardez alors avec `vzdump 105` avant le geste. Rien de tel pour un hôte physique ni un conteneur Docker, qui n'ont pas d'instantané à prendre depuis un hôte.

Non pris en charge : les conteneurs Docker lancés dans un LXC (installez-y un secondaire), les autres nœuds de la grappe (installez Argonis sur chacun), le stockage des invités et les VM arrêtées. Testé sur une API et des systèmes de fichiers factices, pas encore sur un vrai nœud.
