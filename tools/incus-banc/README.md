# Banc Incus réel dans Docker

Un vrai démon Incus, ses vraies instances, et Argonis installé sur l'hôte, comme le décrit
`docs/incus-proxmox.md`. Le banc éprouve ce que les tests ne font que simuler :
- la lecture des fichiers d'une instance par l'API Incus ;
- l'instantané pris avant un geste, puis le retour en arrière ;
- le contrôle d'intrusion d'une instance et son journal SSH ;
- une instance arrêtée et le socket Incus coupé.

Il faut Docker (un conteneur privilégié : Incus y lance ses conteneurs) et un accès réseau :
- Docker Hub pour `debian:trixie` et `debian:bullseye` ;
- le serveur d'images d'Incus (`images:`) ;
- snapshot.debian.org pour deux vieux `sudo` ;
- OSV.dev et endoflife.date, comme en production.

Rien n'est installé sur la machine : le paquet `incus` de Debian est installé dans le conteneur
`argonis-banc-hv-1`. Tout ce que le banc crée porte l'étiquette `argonis.banc=incus` : le
conteneur, son volume (`/var/lib/incus`) et l'image Debian 11 intermédiaire. `down` ne retire que
cela.

**Pas de machine virtuelle.** Incus ne lance une VM que si le module `vhost_vsock` est chargé sur
la machine ; l'agent Incus des VM, par lequel Argonis lit leurs fichiers, passe par lui. Le
charger change la machine elle-même : le banc s'en tient aux instances conteneurs.

## Déroulé

```sh
export ARGONIS_BIN=$PWD/argonis              # facultatif : le binaire de « make build » ; sinon celui de l'image
tools/incus-banc/banc.sh up                  # hv-1, Incus, web1, legacy, edge, clients/app (5 à 10 min)
tools/incus-banc/banc.sh argonis             # http://127.0.0.1:8640, compte argonis
tools/incus-banc/banc.sh analyse
tools/incus-banc/banc.sh osrelease           # contournement : /etc/os-release en fichier, puis « analyse »
tools/incus-banc/banc.sh geste web1          # la commande du geste, exécutée sur hv-1
tools/incus-banc/banc.sh analyse
tools/incus-banc/banc.sh restaure web1       # retour à l'instantané du jour, puis suppression
tools/incus-banc/banc.sh ssh                 # connexions dans web1
tools/incus-banc/banc.sh controle && tools/incus-banc/banc.sh valide   # contrôle, puis références validées
tools/incus-banc/banc.sh intrusion && tools/incus-banc/banc.sh controle
tools/incus-banc/banc.sh arret edge && tools/incus-banc/banc.sh analyse
tools/incus-banc/banc.sh demarre edge
tools/incus-banc/banc.sh socket coupe && tools/incus-banc/banc.sh analyse
tools/incus-banc/banc.sh socket remet
tools/incus-banc/banc.sh sshd-hote on && tools/incus-banc/banc.sh analyse   # services des instances
tools/incus-banc/banc.sh down
```

**Accès.** Le mot de passe du dashboard est dans `$BANC_DIR/ui-password`, par défaut
`/tmp/argonis-incus-banc`. `banc.sh incus …` passe une commande à Incus sur hv-1.

## Ce qui est en place

| Instance | Système | Particularité |
|---|---|---|
| `web1` | Debian 12 (`images:debian/12`) | openssh-server, `sudo` 1.9.13p3-1+deb12u1 (corrigé depuis) |
| `legacy` | Debian 11, image construite ici depuis `debian:bullseye` et archive.debian.org (le serveur d'images n'a plus Debian 11) | fin de la LTS le 31 août 2026 ; `sudo` 1.9.5p2-3 (4 avis) |
| `edge` | Alpine 3.21 (`images:alpine/3.21`) | fin de support le 1er novembre 2026 |
| `app`, projet `clients` | Debian 12 | machine `hv-1.clients.app`, commandes avec `--project clients` |

Stockage `dir`, pont `incusbr0`. Argonis tourne sur hv-1 sans Docker (`ARGONIS_DOCKER=false`), le
connecteur Incus forcé (`ARGONIS_INCUS=true`).

## Ce qu'on doit voir

1. **Après `argonis` et `analyse`** : quatre machines en plus de hv-1, `hv-1.web1`, `hv-1.legacy`,
   `hv-1.edge` et `hv-1.clients.app`, chacune avec ses paquets.
2. **Failles des instances.** Debian et Alpine livrent `/etc/os-release` en lien vers
   `/usr/lib/os-release`. Tant que la lecture par l'API Incus ne suit pas ce lien, les paquets
   d'une instance sont rangés sous l'écosystème « Linux » (« Alpine » sans version) : aucune
   faille. Avec `osrelease` (le lien devient un fichier), web1 a un geste « Mettre à jour les
   paquets système » et legacy et edge un geste « système en fin de support ».
3. **`geste web1`** : la commande copiée du dashboard prend l'instantané
   `avant-argonis-<date>`, met à jour, et se relance sans buter sur le nom. Après `analyse`, le
   geste disparaît. `restaure web1` remet le vieux `sudo`, et le geste revient à l'analyse
   suivante.
4. **`ssh`, `controle`** : la connexion de alice paraît dans la référence de web1. Après
   `valide`, `intrusion` puis `controle` donnent 7 signaux sur web1, dont « Compte toor avec
   les droits de root (UID 0) ».
5. **`arret edge`** : edge sort de la liste à l'analyse suivante.
6. **`socket coupe`** : « Incus de hv-1 non lu », et le geste d'entretien « non lu depuis 2
   analyses : socket absent » ; les instances gardent leur dernier inventaire. `socket remet`
   le fait disparaître.
7. **`sshd-hote on`** : un sshd sur hv-1 seulement. Les services d'une instance doivent rester
   ceux de l'instance.
