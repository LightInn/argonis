---
"argonis": patch
---

Instances Incus et conteneurs Proxmox : les liens symboliques sont suivis comme dans la machine.
`/etc/os-release`, un lien sur Debian et Alpine, n'empêche plus de reconnaître la distribution
(les instances n'avaient aucune faille), et le contrôle d'intrusion lit les alias d'unités et
`/var/spool/cron/crontabs` d'Alpine. Les services d'un invité, leurs ports et ses mises à jour
automatiques sont les siens, jamais ceux de l'hôte : un sshd de l'hôte ne donne plus de geste faux
à une instance. Ses processus et ses ports se lisent dans le `/proc` de l'hôte, rapportés à son
init (prouvé par son cgroup, Proxmox compris) ; ses fichiers sous sa racine sans en sortir par un
lien, sans se bloquer sur une FIFO ni lire sans borne. Le contrôle des ports d'un conteneur Incus se fait par ce même
`/proc` ; quand il est impossible, il est « indisponible ici » et ne retient plus la machine
« non vérifiée ».
