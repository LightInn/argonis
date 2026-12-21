# Incus et Proxmox

Installé sur l'hôte, le collecteur suit aussi les machines qu'il porte : instances Incus (et les clusters k3s qu'elles portent), conteneurs LXC d'un nœud Proxmox VE. Chacune apparaît comme une machine à part.

## Hôte Incus : VM, conteneurs et k3s dans les VM

Sur un hôte Incus, le collecteur détecte le socket (`/var/lib/incus/unix.socket`, ou `ARGONIS_INCUS_SOCKET`). Il inventorie chaque instance **démarrée**, de **tous les projets Incus**, comme une machine à part (`hôte.instance`, ou `hôte.projet.instance` hors du projet `default`) :

- les **paquets du système** de la VM ou du conteneur, lus dans l'instance par l'API Incus (bases dpkg, apk, rpm : rien n'est exécuté ni installé dedans ; l'agent Incus doit tourner dans les VM) ;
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

- Chaque **conteneur LXC démarré** devient une machine à part (`nœud.nom`, ou `nœud.ct101` sans nom). Les **paquets de son système** (bases dpkg, apk, rpm) sont lus depuis le nœud dans son système de fichiers (`/proc/<pid>/root`, sinon `/var/lib/lxc/<vmid>/rootfs`), sans rien exécuter dedans. La lecture est confinée à la racine du conteneur : un lien symbolique qui en sort n'est pas suivi, une base de plus de 256 Mio ou qui n'est pas un fichier ordinaire est ignorée. La mise à jour proposée se lance depuis le nœud (`pct exec <vmid> -- …`).
- Une **VM démarrée** ne se lit pas de l'extérieur : un seul avertissement par tour liste celles où installer un secondaire (`argonis secondary join …`). Une VM en sort dès qu'un secondaire portant son nom envoie ses inventaires, ou si elle est exclue (`connectors.proxmox_ignore`, `ARGONIS_PROXMOX_IGNORE` : pare-feu, routeur, Windows…, par numéro ou par nom).

Un invité arrêté ou supprimé disparaît au tour suivant. `ARGONIS_PROXMOX=false` coupe la source ; `true` signale un nœud introuvable ; `auto` (défaut) l'active quand `/etc/pve` est présent et un jeton donné.

Non pris en charge : les conteneurs Docker lancés dans un LXC (installez-y un secondaire), les autres nœuds de la grappe (installez Argonis sur chacun), le stockage des invités et les VM arrêtées. Testé sur une API et des systèmes de fichiers factices, pas encore sur un vrai nœud.
