# Détection de compromission (signaux d'intrusion) toutes les 24 h

Statut : **approuvée**. L'étape 1 est construite (plan `docs/superpowers/plans/2026-12-16-detection-compromission-etape1.md`) ; l'étape 2 (contrôles lourds de l'hôte) n'est pas commencée.

## Pourquoi

Argonis dit quelles failles existent, pas si quelqu'un est déjà entré. Sur l'infra de l'utilisateur (hôte Incus, VM k3s en dev, staging, tooling, feat) il n'existe aucun processus pour repérer un attaquant présent : clé SSH ajoutée, compte ou service créé, tâche planifiée, port qui écoute, connexion d'une adresse inconnue, binaire système modifié. L'hôte Incus contrôle toutes les VM : s'il tombe, tout tombe.

Exigence de l'utilisateur, au même rang que la détection : **les contrôles ne doivent pas gêner les applications**. Mieux vaut un contrôle très optimisé, plus lent, qui consomme à peine de CPU, de disque et de mémoire, qu'un contrôle rapide qui se remarque.

Réussite : au moins une fois par 24 h, Argonis contrôle l'hôte et chaque VM, et signale ce qui est suspect ou ce qui a changé depuis un état de référence **validé par l'utilisateur**, avec une alerte, et dit clairement quand il n'a **pas pu** contrôler une machine.

## Hors périmètre

- Pas un EDR, pas de détection en temps réel, pas de remédiation : Falco et CrowdSec (déjà dans les clusters) couvrent le temps réel dans les conteneurs. Reprendre leurs alertes est un chantier séparé, plus tard.
- Pas de contrôle à l'intérieur des conteneurs ni des pods.
- Pas d'analyse du trafic réseau.

## À éviter

- Un contrôle qui se fait sentir : pic de CPU ou de disque, parcours complet d'un système de fichiers, lecture d'un journal entier, plusieurs machines lues en même temps.
- Un déluge de faux positifs (mises à jour `apt`, `cron` légitimes) : l'utilisateur coupera la fonction.
- Un rapport « tout va bien » qui rassure à tort : une machine illisible, un contrôle impossible ou une référence non validée ne sont jamais présentés comme « propre ».
- Stocker des secrets : jamais de hachage de mot de passe, de clé privée ni de contenu de `shadow` ; des empreintes de clés publiques, des noms de comptes, des adresses IP seulement.

## Contraintes

- Deux processus qui ne se parlent qu'à travers SQLite : le collecteur (root) lit les machines et écrit ; le web ne fait que lire et dépose des demandes (table `meta`, repris par `collector.Loop` avec `TakeMeta`).
- Réglages dans `settings.Fields` (`Effective`, `valueOf`) ; champs d'API additifs seulement, documentés dans `docs/api.md` ; code, interface et docs en français ; CSP stricte du dashboard.
- Les alertes de vulnérabilités ont un format verrouillé (`TestAlertFormat`) : les nouveaux signaux ont leur propre format, sans toucher à celui-là.

## Approches considérées

| | Description | Compromis |
|---|---|---|
| A | Un moteur de contrôles qui lit des fichiers : l'hôte en local, les VM par l'API Incus. Rien à installer. | Rapide ; ne voit ni processus ni intégrité des binaires. |
| B | Un Argonis secondaire dans chaque machine, avec de vrais contrôles en root. | Le plus complet ; à installer partout, et un attaquant dans la VM peut falsifier ce qu'elle rapporte. |
| **C (retenue)** | A d'abord, sur l'hôte et les VM ; puis les contrôles profonds de B **sur l'hôte Incus seulement** (le plus précieux). | Un seul moteur, deux sources de lecture ; livrable en deux temps. |

Choisie par l'utilisateur : C.

## Performance : un contrôle qui ne se remarque pas

Principe : **lent et sobre plutôt que rapide.** Le contrôle a un budget, il le respecte, et il dit ce qu'il a coûté.

Mesures (les valeurs par défaut sont celles du plan ; chacune est réglable) :

- **Un seul travail à la fois** : une machine, un contrôle, une lecture à la fois. Jamais de parallélisme entre machines. Les VM sont lues l'une après l'autre.
- **Débit plafonné** : un limiteur (seau à jetons) borne les fichiers lus par seconde et les octets par seconde (défaut : 50 fichiers/s, 5 Mio/s), localement comme par l'API Incus. Une pause entre deux contrôles.
- **Priorité la plus basse** : tout processus lancé par un contrôle passe par `nice -n 19` et `ionice -c 3` (classe « idle » : il ne prend le disque que s'il est libre) ; les lectures du collecteur lui-même se font dans un fil dont la priorité CPU est abaissée (`setpriority` sur le fil, Linux), sans toucher au reste du collecteur.
- **Fenêtre calme** : le contrôle se lance à une heure creuse (réglage `intrusion.hour`, défaut 03:00 heure locale), pas à intervalle fixe depuis le démarrage. Si la machine était éteinte à cette heure, il se rattrape dès qu'elle est lisible.
- **Aucun parcours de l'arborescence** : les contrôles de l'étape 1 lisent des fichiers connus (liste fermée), jamais `find /`. Un dossier listé (`cron`, `systemd`, `sudoers.d`) est plat et petit.
- **Lecture bornée** : taille maximale par fichier (défaut 1 Mio). Un journal plus gros est lu **par la fin** quand la source le permet (lecture locale : saut de fichier) ; sinon le contrôle de connexions est déclaré « impossible : journal trop gros », jamais lu en entier. Les ports (`/proc/net/*`) sont de petits fichiers.
- **Incrémental** : un fichier dont la taille et la date de modification n'ont pas changé depuis le dernier passage n'est ni relu ni ré-haché (la référence retient taille et date). Seuls les fichiers modifiés coûtent.
- **Budget de temps** : durée maximale par machine (défaut 10 min). Au-delà, le passage s'arrête, la machine est marquée « incomplet » avec les contrôles non faits ; ils reprennent au passage suivant.
- **Étape 2 (contrôles lourds sur l'hôte)** : `dpkg --verify` relit des milliers de fichiers. Il est donc **réparti** : les paquets critiques (`openssh-server`, `sudo`, `login`, `libc6`, `cron`, `systemd`, `bash`, `coreutils`, le noyau) chaque jour, les autres par tranche d'un septième : couverture complète en 7 jours, coût quotidien faible. Cette cadence plus lente que 24 h est un compromis assumé et affiché.
- **Mémoire bornée** : lecture en flux, jamais un fichier entier de plus que la limite en mémoire ; pas de liste complète de fichiers retenue.
- **Mesuré et affiché** : chaque passage enregistre dans `intrusion_runs` sa durée, le nombre de fichiers et d'octets lus, et le temps CPU consommé. Le dashboard les montre : l'utilisateur voit ce que le contrôle lui coûte.
- **Interrupteur** : `intrusion.interval` à « off », ou un passage en cours abandonné proprement quand le collecteur s'arrête.

Tests de cette exigence (obligatoires, pas facultatifs) : le limiteur respecte son débit (horloge simulée) ; aucun contrôle de l'étape 1 n'appelle un parcours récursif (le `Reader` de test échoue si on liste plus d'un niveau) ; un fichier inchangé n'est pas relu ; un journal au-dessus de la limite n'est pas lu en entier ; le budget de temps interrompt un passage et le marque « incomplet » ; les commandes externes sont lancées sous `nice` et `ionice`.

## Conception

### Moteur

Nouveau paquet `internal/intrusion`. Une interface de lecture, deux implémentations :

- `Reader` : lire un fichier, lister un dossier, lire un lien symbolique ; implémentée par la lecture locale (racine configurable, comme `HostRoot`) et par l'API Incus (`ReadFile` existe ; **le listage de dossier est à ajouter** au client `internal/incus`).
- `Check` : `ID`, `Run(ctx, Reader) ([]Observation, error)`. Une `Observation` porte une clé stable (ex. `authorized_keys:www-data:SHA256:…`), un titre, un détail, une gravité et un type : `rule` (règle absolue, sans référence) ou `state` (à comparer à la référence).

### Contrôles de l'étape 1 (fichiers, hôte et VM)

Règles absolues (alertent même sans référence) :

- compte autre que `root` avec UID 0 ; compte système avec un mot de passe défini ou un shell de connexion alors qu'il n'en a normalement pas ;
- `/etc/ld.so.preload` non vide ;
- clé dans `authorized_keys` d'un compte de service (`www-data`, `nobody`…) ;
- unité `systemd` ou tâche `cron` qui lance un exécutable situé dans `/tmp`, `/dev/shm`, `/var/tmp` ou un dossier caché.

États comparés à la référence :

- empreintes des clés autorisées de chaque compte ; liste des comptes et groupes ; `sudoers` et `sudoers.d` ;
- fichiers `cron` et unités `systemd` (nom et empreinte du contenu) ; `rc.local`, `profile.d`, `ld.so.conf.d`, configuration `sshd` et `pam.d` ;
- ports TCP/UDP en écoute (lecture de `/proc/net/tcp*`, `udp*`) ;
- connexions SSH réussies dans `/var/log/auth.log` : adresses sources déjà vues (ensemble), connexions `root`.

Une machine dont un fichier requis est illisible produit « contrôle impossible » pour ce contrôle, jamais « rien à signaler ».

### Contrôles de l'étape 2 (hôte Incus seulement, commandes locales)

Binaires système modifiés (`dpkg --verify`), processus dont l'exécutable a été supprimé (`/proc/*/exe` « (deleted) »), nouveaux fichiers SUID/SGID, modules noyau chargés inattendus. Même moteur ; une troisième implémentation de `Reader`/exécuteur locale.

### Référence (« baseline ») et validation

- Au premier passage, les observations `state` sont enregistrées comme **à valider** : l'utilisateur les relit et les valide (une par une ou toutes) depuis le dashboard, l'API ou le MCP. Tant que la référence n'est pas validée, le rapport le dit et les règles absolues restent seules actives.
- Cela répond au piège de la première référence : un implant déjà présent y entrerait en silence ; l'utilisateur voit la liste complète avant de la valider.
- Ensuite, tout écart (ajout, modification, retrait) est un signal « changé depuis la référence », à valider à son tour s'il est légitime.

### Données

- `intrusion_baselines(node, check, key, fingerprint, first_seen, validated_at)` : jamais de contenu secret.
- `intrusion_signals(id, node, check, kind, severity, title, detail, first_seen, last_seen, status, status_note)` : statuts comme le suivi des failles (ouvert, en cours, risque accepté, faux positif) ; un signal disparu est clos, pas supprimé.
- `intrusion_runs(node, started_at, finished_at, ok, incomplete, unreadable_checks, files_read, bytes_read, cpu_ms, message)` : dernier contrôle de chaque machine, ce qui n'a pas pu être lu, et ce que le passage a coûté.
- La référence retient aussi la taille et la date de modification de chaque fichier suivi (passage incrémental).

### Planification

- `collector.Loop` gagne un intervalle de contrôle (`CheckEvery`, 24 h par défaut), à côté de `ScanEvery` et `MatchEvery` ; réglage `intrusion.interval` (durée, « off » pour couper), relu à chaud par le `reloader`.
- Contrôle à la demande : le web dépose `intrusion_request` dans `meta`, le collecteur le prend.
- Une machine silencieuse ou arrêtée : « contrôle impossible », visible, et compté dans les alertes de machines muettes existantes.

### Présentation

- Dashboard : une page **Intrusions** (onglet) : état de chaque machine (dernier contrôle, référence validée ou non, contrôles impossibles), signaux ouverts avec leur raison, bouton de validation de la référence. `Tab` et `Version` sur la struct de page.
- API : `GET /api/v1/intrusion` (signaux, machines, dernier contrôle), `POST` de validation et de suivi, champs additifs, documentés dans `docs/api.md`.
- MCP : un outil `argonis_intrusion`.
- Alertes (`notify.Broadcast`) : un message par signal nouveau de gravité haute ou critique, format propre (`ARGONIS INTRUSION [gravité] machine - titre`), avec seuil réglable comme les failles.
- README : section « Ce que ce contrôle ne voit pas » : un attaquant root peut falsifier les fichiers et les commandes d'une machine qu'il contrôle ; le contrôle réduit le risque, il ne le supprime pas.

## Laissé au constructeur

- La liste exacte et les seuils de chaque règle (ne pas inventer de faux positifs : préférer une règle prudente) ; le nom des clés d'observation.
- Le format de lecture de `auth.log` (journald seul : « contrôle impossible » plutôt que de deviner).
- Le découpage des fichiers et des tests ; le style de l'onglet.

## À vérifier avant de construire

- L'API Incus des fichiers renvoie bien le listage d'un dossier et lit les fichiers de `/proc` dans une VM (non vérifié).
- Les VM ont `/var/log/auth.log` (rsyslog) ; sinon seul le contrôle de connexions est impossible.
- Le coût d'un passage sur ~5 machines reste faible (fichiers petits ; tailles bornées à la lecture) : à mesurer sur l'infra réelle avec les compteurs de `intrusion_runs`.
- Que l'API Incus renvoie la taille et la date de modification d'un fichier de VM (en-têtes de la réponse) sans lire son contenu, pour l'incrémental et pour refuser un journal trop gros. Sinon : relecture complète des petits fichiers (bornée) et contrôle de connexions déclaré impossible quand la taille est inconnue.
- `setpriority` sur un fil Go (`runtime.LockOSThread` + appel Linux par identifiant de fil) : à valider ; repli : exécuter les lectures dans un sous-processus lancé sous `nice` et `ionice`.
