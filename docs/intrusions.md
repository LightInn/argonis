# Détecter une intrusion

Rien d'autre ne cherche un attaquant **déjà présent** : Argonis lit les failles, pas les traces. Une fois par jour (à 03:00 par défaut), le collecteur lit chaque machine, l'hôte et ses instances Incus démarrées, et y cherche des signes d'intrusion. Chaque secondaire en fait autant sur sa propre machine, au même rythme et avec les mêmes bornes, et envoie le passage au principal ; ses signaux et ses alertes sont ceux d'une machine du principal. Un secondaire dont aucun passage n'est arrivé est dit *non contrôlé*, avec la raison (version plus ancienne que celle du principal, ou premier passage attendu) : il n'est jamais lu comme sain. L'onglet **Intrusions** du dashboard, l'application desktop (`GET /api/v1/intrusion`) et l'outil MCP `argonis_intrusion` montrent le résultat.

## Ce qui est regardé

Des fichiers connus, jamais un parcours des disques :

| Contrôle | Règle absolue (toujours anormal) | Suivi des changements |
| --- | --- | --- |
| comptes | un second compte root (UID 0), un compte sans mot de passe, un compte de service avec un mot de passe, ou avec un shell de connexion quand quelque chose l'ouvre : un mot de passe utilisable, une clé SSH (dans son dossier, dans le fichier que nomme `AuthorizedKeysFile`) ou `AuthorizedKeysCommand` (gravité moyenne pour `postgres`, `git`… qui ont un shell par conception). Verrouillé et sans clé, comme le `postgres` de Debian, personne ne s'y connecte : pas de signal, le compte est attendu avec sa raison ; le signal naît si un mot de passe ou une clé apparaît, en disant lequel, et un signal ouvert se clôt seul, avec la raison dans son suivi | liste des comptes et des groupes |
| `/etc/ld.so.preload` | non vide (technique de rootkit) | |
| clés SSH | une clé autorisée pour un compte de service | empreintes des clés de chaque `authorized_keys`, commande forcée signalée |
| tâches planifiées, unités systemd | une commande dont le **programme lancé** est dans `/tmp`, `/var/tmp`, `/dev/shm` ou un dossier caché (pas ses arguments : `find /tmp -delete` est sans suite) | cron, `cron.d`, `cron.*`, unités et minuteurs |
| démarrage et accès | | `rc.local`, `sshd_config`, `pam.d`, `profile.d`, `ld.so.conf*`, `sudoers`, `sudoers.d` |
| ports | | ports TCP et UDP en écoute (`/proc/net`), sauf les ports éphémères (≥ 32768) de la boucle locale et de l'UDP, qui changent chaque jour ; chacun avec le programme qui l'écoute (voir plus bas) |
| connexions SSH | une connexion de root par mot de passe (avec leur nombre et l'heure de la dernière, en UTC ; si une clé se connecte juste après depuis la même adresse, le détail le dit, avec son empreinte, si elle est autorisée et son commentaire, sans conclure ; le remède donne les deux voies : ce n'est pas vous (retirer la clé, bloquer l'adresse, fermer le mot de passe), c'est vous à l'installation (fermer le mot de passe) ; « vérifier » donne le `journalctl` qui les montre) | qui se connecte, et d'où, une ligne par compte et par adresse avec le nombre de connexions (fin de `auth.log`, sinon journal de systemd : les seules connexions réussies de la dernière semaine, aussi dans les conteneurs et les VM Incus) |

Dans le journal de systemd, seules les connexions réussies sont lues (`journalctl --grep`), au plus 2000 par lecture. Sur un serveur exposé, les dizaines de milliers de refus d'une semaine ne prennent donc pas leur place. Un outil de déploiement qui se connecte en boucle (Coolify) peut à lui seul remplir une lecture. Il est alors compté (« au moins … ») puis écarté de la lecture suivante, qui remonte la semaine pour les autres comptes : quatre lectures au plus. Seule sa méthode est écartée : un mot de passe root depuis la même adresse reste vu. Un `journalctl` sans filtre de motif ne fait qu'une lecture utile.

`journalctl` hérite de la priorité minimale du contrôle. Il ne part donc jamais pendant une analyse d'images : dans le même service plafonné à un CPU (`CPUQuota=100%`), il n'en recevrait que quelques pour cent. Sur un journal de 4 Go, une semaine de connexions se lit en 1 à 3 s seule, mais en 18 à 35 s à côté de l'analyse. Le passage attend donc la fin de l'analyse du tour, et une analyse lancée entre-temps est attendue avant la lecture (3 minutes au plus). Chaque lecture est bornée à 3 minutes, pour l'hôte comme pour les instances Incus.

Si elle n'aboutit pas quand même, le motif dit la vraie cause : « lecture trop longue : journalctl arrêté après 3 min », ou « journalctl tué par le système », sans doute faute de mémoire dans le service. Il ne dit jamais que le journal n'est pas lisible. Le passage est alors refait 15 minutes plus tard, trois fois au plus, puis au passage suivant.

Une connexion n'est lue qu'au début d'un message de sshd : un nom d'utilisateur refusé, que sshd recopie tel quel (« Invalid user … »), ne peut pas en fabriquer une, ni une élévation par `sudo` ou `su`. Dans `auth.log`, seules les lignes du programme `sshd` (ou `sshd-session`) sont lues ; syslog ne sait pas qui écrit, et un compte local peut encore s'y faire passer pour sshd (`logger -p auth -t sshd`). Le journal de systemd, lui, sait de quelle unité vient chaque entrée.

Le journal de systemd d'une VM Incus (un nœud k3s, souvent) est lu par l'API de fichiers de son agent, puis par le `journalctl` de l'hôte ; pour lui, rien n'est exécuté dans la VM. Les fichiers du journal système sont lus du plus récent au plus ancien, au plus quatre et 128 Mo par passage, copiés sur le disque de l'hôte (à côté de la base), jamais en mémoire, puis effacés. Avec les réglages par défaut de journald, le fichier actif tient toujours dans ce budget ; sinon le contrôle reste impossible, et le motif dit le réglage qui le rend lisible (`SystemMaxFileSize=128M` dans le `journald.conf` de la VM).

## Le premier passage, puis les écarts

**Le premier passage dresse l'état de la machine**, il ne juge pas. Ce qu'il a trouvé s'affiche comme *référence à valider* : relisez-le, puis validez. La validation ne vaut que pour la liste que vous avez vue : un élément arrivé entre-temps la refuse (409) et se relit.

**Sur un serveur déjà rempli, la référence se valide par lots**, par exemple : « 191 éléments en 9 lots, à valider d'un clic ; 11 à regarder un par un ».

Un lot réunit une famille, même si ses éléments ne se suivent pas dans la liste :
- les ports publiés par Docker ;
- les connexions SSH d'un même compte ;
- les fichiers de paquets modifiés depuis leur installation (`dpkg --verify` les montre) ;
- les fichiers écrits sur place, dossier par dossier ;
- les groupes sans membre ni droit ;
- ce qui est démontrablement d'origine.

Les lots sont cochés d'avance. Ce qui donne un accès sans être d'origine reste à regarder un par un : clé SSH, sudoers, compte, groupe qui a des membres, PAM, sshd. Un port ouvert à tout le réseau qu'aucun conteneur ne publie aussi.

**Chaque port nomme le programme qui l'écoute**, dans la liste à relire comme dans le signal d'un port apparu : « Programme : sshd, unité ssh.service, paquet openssh-server ». Le collecteur tourne en root et le lit lui-même dans `/proc`, comme l'écoute de l'hôte à l'inventaire : les sockets de `/proc/net`, puis les descripteurs de chaque processus. Rien n'est exécuté. Il donne le nom du processus et, quand ils se lisent, son unité systemd (instance comprise : `getty@tty1.service`), son paquet, ou son exécutable hors paquet (« exécutable hors paquet : /tmp/x/nc »). Pour le processus d'un conteneur, il donne le conteneur et son image, ou le pod Kubernetes. Pour un port publié par Docker, il nomme le conteneur qui est derrière `docker-proxy`. « Si ce n'est pas vous » dit alors comment l'arrêter (`systemctl disable --now nginx.service`, `docker stop web1`). L'unité se lit dans le cgroup entier du processus : une commande `systemctl` en root n'est proposée que pour une unité de `system.slice`. Un service utilisateur est dit comme tel, avec son compte (« service utilisateur de alice : ssh.service ») : un compte nomme ses unités comme il veut, et la commande vise la sienne (`systemctl --user -M alice@ disable --now ssh.service`), jamais l'unité du système du même nom. Le nom que se donne un processus ne décide de rien : « activation par socket » n'est dit que si l'exécutable réel est celui du paquet systemd (ou inetd), et le conteneur derrière `docker-proxy` que si l'exécutable est celui du paquet de Docker et qu'un conteneur publie ce port ; sinon le processus est décrit par son exécutable. Sur un secondaire et dans un conteneur Incus, c'est pareil. Dans une machine virtuelle, Argonis ne lit pas les processus : la commande `ss -lntup` reste.

Le programme n'entre pas dans l'empreinte du port. Changer de programme sur un même port ne fait donc pas d'écart, pour trois raisons. Le lire est une course : un service qui redémarre au moment du passage n'a plus de processus. Un conteneur change de nom à chaque déploiement. Et un programme remplacé sous le même nom n'en paraîtrait pas plus suspect. Ce qui livre le programme est surveillé ailleurs : les fichiers des paquets, les unités systemd, les tâches planifiées. Le programme affiché est celui du dernier passage.

Les commandes « vérifier » et « si ce n'est pas vous » se lancent telles quelles sur Debian 12 et 13, sous bash comme sous fish (en root). Elles n'appellent que ce que ces systèmes installent d'office : pas `last` ni `lastlog`, absents de Debian 13 (wtmp y est retiré) ; les connexions et sessions d'un compte se lisent dans le journal (`journalctl -g`). Une adresse se bloque avec `nft`, avant la traduction d'adresses de Docker, pour la durée de l'enquête (rien n'est gardé au redémarrage) ; `ufw deny from` est donné à côté, pour qui l'utilise.

Ce que vous ne cochez pas attend, sans empêcher la surveillance : il garde comme référence provisoire l'état vu au dernier passage, et signale s'il change ou disparaît. Ce qui apparaît ensuite est un ajout ordinaire. Un lot se valide tel que vous l'avez vu : si un élément y est apparu entre-temps, le lot est refusé et la page se relit.

« D'origine » ne s'obtient que sur preuve, jamais par ressemblance. Prenons un fichier de configuration géré par ucf (`sshd_config`) qu'une mise à jour en `--force-confold` a gardé à la version précédente, sans le modifier. Si sa somme figure dans les tables précédentes d'ucf (`/var/lib/ucf/hashfile.0` à `.7`), il passe « version précédente livrée par le paquet ». Le cache d'ucf ne prouve rien de plus : il garde la nouvelle version, pas l'ancienne.

Après, tout écart (nouveau compte, nouvelle clé, nouveau port, fichier modifié, élément disparu) devient un signal. Vous le classez *en cours*, *risque accepté* (il entre alors dans la référence) ou *faux positif*. Après une mise à jour d'Argonis qui fait suivre un nouveau genre d'élément, ses lignes sont à relire et restent surveillées jusqu'à la validation : un changement avant la validation est un écart ordinaire. Une ligne qui disparaît avant la validation sort de la liste à relire, mais son signal « Disparu » reste ouvert jusqu'à ce que vous le régliez. **Tant que la référence n'est pas validée, seules les règles absolues alertent** : un implant déjà présent le premier jour ne passe donc pas inaperçu.

Les alertes ont le format `ARGONIS [!] #INTRUSION - machine`, puis le changement le plus grave, combien d'autres et quoi faire si ce n'est pas vous (« Pas vous : retirez sa ligne de /root/.ssh/authorized_keys »). Le seuil se règle (`intrusion.alert_min`, `ARGONIS_INTRUSION_ALERT_MIN` : `critique`, `haute` par défaut, `moyenne`).

Un écart est de gravité haute, donc alerte au seuil par défaut, quand il ouvre un accès : clé SSH, compte de connexion, membre d'un groupe d'administration (sudo, docker, lxd…), sudoers, fichier de démarrage, tâche planifiée ou unité systemd hors paquet, port joignable depuis le réseau. Les autres écarts restent au dashboard et dans le rapport de la semaine. Une mise à jour de paquets ordinaire ne produit ni signal ni alerte : un fichier qui redevient exactement celui de son paquet suit la référence. La mise en route sur plusieurs machines, et le premier contrôle après une mise à jour d'Argonis, n'envoient qu'un message pour tout le parc.

**Un contrôle qui n'a pas pu lire ses fichiers n'est jamais « propre »** : il est signalé *impossible* avec son motif (machine arrêtée, journal d'authentification absent ou trop gros, droits). Une instance arrêtée est enregistrée *impossible* (« machine arrêtée »), jamais laissée sur un ancien « rien à signaler » ; la page ne montre pas « propre » un passage de plus de 36 h. Un passage qui dépasse son temps est marqué *incomplet* : le budget borne aussi une lecture qui ne reviendrait pas, et les contrôles non faits sont refaits au passage suivant. Un dossier suivi de plus de 2000 entrées est refusé (contrôle impossible) plutôt que lu pendant des heures.

## Il ne gêne pas les applications

Le contrôle est lent à dessein : une machine à la fois, un fichier à la fois, au plus 50 fichiers et 5 Mio par seconde, 1 Mio par fichier, fin des journaux seulement, priorité CPU minimale du fil sous Linux, 10 minutes au plus par machine, heure creuse. Un fichier dont la taille et la date n'ont pas changé n'est pas relu. Chaque passage note ce qu'il a coûté (durée, fichiers, octets, CPU), affiché dans l'onglet.

Fréquence et heure : `intrusion.interval` (`ARGONIS_INTRUSION_INTERVAL`, `24h`, au moins `1h` ; `off` le coupe) et `intrusion.hour` (`ARGONIS_INTRUSION_HOUR`, `3`, heure du serveur), dans **Réglages › Analyses**. Après une mise à jour d'Argonis, sur le principal comme sur un secondaire, le passage se refait peu après le démarrage, sans attendre l'heure creuse : un contrôle que l'ancienne version ne savait pas faire (« impossible ») est refait par la nouvelle. Une fois par démarrage : s'il reste impossible, il n'est pas relancé en boucle.

## Ce que ce contrôle ne voit pas

- Il lit des fichiers : un attaquant qui a pris **root** sur une machine peut les falsifier. Il peut aussi remettre à l'identique la taille et la date d'un fichier modifié, et ce fichier ne sera alors pas relu. Un contrôle fait depuis l'hôte n'est pas une preuve contre un attaquant qui contrôle l'hôte.
- Un **rootkit dans le noyau** peut cacher un fichier, un compte ou un port au contrôle, qui lit les fichiers tels que le noyau les montre. « D'origine » repose sur la base des paquets, qu'un attaquant root peut aussi réécrire.
- Ce qui ne vit qu'**en mémoire** (programme lancé puis effacé, code injecté dans un processus) ne laisse rien dans les fichiers relus.
- Il ne vérifie pas encore l'intégrité des programmes (`dpkg --verify`), les processus en cours, les fichiers SUID ni les modules du noyau : c'est l'étape suivante, plus coûteuse, qui devra être répartie sur plusieurs jours.
- Il ne regarde pas à l'intérieur des conteneurs ni des pods (seuls les ports qu'ils publient sur l'hôte sont vus) : pour cela, Falco et CrowdSec, quand ils tournent déjà dans vos clusters.
- Il ne bloque rien et ne nettoie rien : il alerte, la réponse est à vous.
- Dans un cluster Kubernetes, le collecteur ne contrôle pas son propre conteneur ; il contrôle les instances Incus qu'il peut lire.

## Un cluster k3s dans des VM, Argonis dans le cluster

Installé par le chart Helm, Argonis lit le cluster depuis un pod : il voit les pods de chaque nœud, mais ni les fichiers ni le réseau des nœuds. Il ne les contrôle donc pas, et l'onglet le dit une fois par cluster, sans alerte : un contrôle qu'Argonis ne peut pas faire n'est pas un signe d'intrusion. Le chart ne demande pas l'accès aux nœuds (`hostPID`, `hostNetwork`, la racine de l'hôte montée) : un pod qui l'aurait serait root sur le nœud, pour un contrôle qu'un service installé fait mieux.

Pour contrôler les nœuds, au moindre privilège :

- **Les nœuds sont des VM Incus** : installez Argonis sur la machine qui les porte ([Incus et Proxmox](incus-proxmox.md)). Il lit chaque VM démarrée par l'API d'Incus, sans rien installer dedans. Les fichiers passent par l'API de fichiers de l'agent Incus ; `/proc` n'y est pas lisible (l'agent annonce une taille nulle et rend un fichier vide), alors les ports en écoute sont lus par `cat /proc/net/tcp` (et `tcp6`, `udp`, `udp6`) lancé dans la VM par l'agent (`incus exec`, sans shell ni terminal). La sortie arrive par les websockets d'Incus et n'est lue que jusqu'à 1 Mio par fichier : rien n'est écrit sur le disque de l'hôte (le mode « sortie enregistrée » d'Incus copierait tout ce qu'écrit la commande, sans borne). Au-delà de cette taille ou de 30 secondes, la commande reçoit SIGKILL. C'est la seule commande lancée dans une VM. Sans agent qui réponde, le contrôle des ports est « indisponible » : une ligne calme, une seule pour toutes les VM dans ce cas.
- **Les nœuds sont des machines** (ou des VM d'un autre hyperviseur) : installez Argonis en secondaire sur chacune ([Sur un nœud](kubernetes.md#sur-un-nœud--k3s-rke2-k0s-microk8s-kubeadm)). Il se contrôle lui-même et envoie ses passages au principal.

Avant la version 0.19, les ports d'une instance Incus étaient lus par l'API de fichiers, qui rend `/proc` vide : chaque instance affichait en rouge « Contrôle des ports en écoute impossible : /proc/net/tcp vide ou illisible ». Ce n'était pas un signe d'intrusion.
