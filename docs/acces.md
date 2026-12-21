# Sécurité de l'accès

Le dashboard liste toutes les faiblesses de vos machines : ne l'exposez jamais directement sur Internet. Cette page dit comment l'ouvrir, comment s'y connecter et comment appairer l'application desktop. Le modèle de menace et la marche à suivre si vous perdez l'accès sont dans [Sécurité d'Argonis](securite.md).

## Ouvrir le dashboard

Par défaut, il n'écoute que sur `127.0.0.1:8484`. Trois voies, que [Mettre le dashboard à l'abri](securite.md#mettre-le-dashboard-à-labri) détaille (`sudo argonis setup` sait régler les deux premières) :

- **un tunnel SSH**, le plus simple : `ssh -L 8484:127.0.0.1:8484 votre-serveur`, puis `http://localhost:8484` ;
- **un proxy inverse en HTTPS** sur un domaine (Caddy, ou le Traefik de Coolify), seule voie où les passkeys valent pour votre domaine ;
- **un VPN** (Tailscale, WireGuard) : mettez l'adresse VPN du serveur dans `ARGONIS_LISTEN`.

Sans passkey ni mot de passe, l'écoute locale laisse entrer sans connexion qui est sur la machine. Argonis reconnaît un proxy inverse à ses en-têtes (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`…) et lui demande alors la connexion. Un proxy qui n'en ajoute aucun ne se reconnaît pas : nginx avec un simple `proxy_pass` sans `proxy_set_header`, ou un relais TCP comme socat ou stunnel. **Derrière un proxy, quel qu'il soit, enregistrez une passkey ou définissez un mot de passe** : c'est la seule vraie protection.

Sur une adresse non locale sans mot de passe, le dashboard est **fermé** : seule la page de connexion répond, le temps d'enregistrer la première passkey.

Un proxy inverse hors de la machine (Traefik ou Coolify dans Docker) se déclare dans `ARGONIS_TRUSTED_PROXIES` (`/etc/argonis/web.env`, ex. `172.16.0.0/12`) : son `X-Forwarded-For` est cru et ses connexions ne sont pas limitées par adresse.

## Passkeys

Une passkey (WebAuthn : empreinte, visage, code du téléphone, clé de sécurité) remplace le mot de passe. La première ne peut pas être enregistrée par n'importe qui : il faut un code à usage unique émis **sur le serveur**.

```sh
sudo argonis passkey add       # affiche un code XXXX-XXXX-XXXX-XXXX, valable 15 minutes
```

Ouvrez `/connexion`, collez le code, nommez la passkey et suivez le navigateur : la session s'ouvre. Les suivantes s'ajoutent depuis **Réglages › Accès** (sans code, depuis une session ouverte par passkey), où elles sont listées et révocables. Les sessions ouvertes sont listées au même endroit, chacune fermable. Sur le serveur :

```sh
sudo argonis passkey list                    # passkeys et identifiants
sudo argonis passkey revoke <id>             # révoque une passkey et ferme ses sessions
sudo argonis passkey sessions                # sessions ouvertes du dashboard
sudo argonis passkey sessions --close <id>   # en ferme une ; --close-all les ferme toutes
```

Passkey perdue : voir [Si vous perdez l'accès](securite.md#si-vous-perdez-laccès).

- **Adresse** : une passkey vaut pour un domaine et exige HTTPS. Argonis prend le domaine de l'adresse du dashboard (réglage « Adresse du dashboard », `ARGONIS_DASHBOARD_URL`, à défaut `ARGONIS_PUBLIC_URL`) ; mettez le dashboard derrière un proxy inverse en HTTPS sur ce domaine. Par un tunnel SSH, `http://localhost:8484` fonctionne aussi (domaine `localhost`, passkeys distinctes). Sans adresse utilisable, la page de connexion dit ce qui manque.
- **Session** : cookie `HttpOnly`, `Secure`, `SameSite=Lax` (un lien d'alerte ouvre la faille sans redemander la passkey), jeton gardé haché en base. Elle expire après 7 jours sans visite et 30 jours au plus. Sans session, la page demandée est retenue et rouverte après la connexion. « Se déconnecter » est dans Réglages › Accès.
- **Journal des accès** : Réglages › Accès montre les dix derniers événements (connexions, échecs, passkeys ajoutées ou révoquées). Une passkey ajoutée ou une connexion depuis une adresse jamais vue part en alerte `#ACCES`.
- **Lecture seule** : pour un collègue, Réglages › Accès crée un code d'invitation (ou `sudo argonis passkey add --lecture`). Sa passkey ouvre les pages d'état, jamais les réglages, la page Accès ni le suivi, et le serveur refuse toute écriture. Elle ne coupe pas le mot de passe.
- **Lecture limitée à un dossier** : pour une flotte partagée entre clients ou équipes, le code d'invitation se limite à un [dossier](dossiers.md) (menu « Voit » de Réglages › Accès, ou `sudo argonis passkey add --lecture --dossier nom` ; `--dossier -` : les cibles sans dossier). Le lecteur ne voit que les cibles de ce dossier, sur toutes les pages qu'il ouvre (Aperçu, À faire, Failles, Projets, fiches de cible et de faille, palette ⌘K) : l'adresse et le cookie du filtre sont ignorés, le dossier est fixé par sa passkey. Les pages de toute la flotte (machines, intrusions, veille, historique, versions, alertes) lui sont refusées ; l'Aperçu tait les machines muettes, les analyses et le journal des correctifs, et sa courbe des 30 jours ne compte que le dossier. Ce que la base garde à part des constats ne montre aussi que le dossier : « Suivies et disparues » (décisions sur des failles parties, cible retirée comprise), l'historique d'une faille dont la fiche est partie, la revérification d'un geste partagé avec un autre dossier (ses cibles seulement, sans le message d'échec qui nommerait les autres machines). La fiche d'une faille que le dossier n'a pas et n'a jamais eue répond « introuvable », comme une faille inconnue : rien ne dit qu'elle existe ailleurs. Toute page ajoutée plus tard lui est fermée tant qu'elle n'est pas relue (`folderReaderRoutes`, vérifié par un test qui ouvre toutes les routes avec une telle session, sur une base qui garde, dans l'autre dossier et hors de tout dossier, des décisions, des cibles retirées, un historique, une fiche purgée, une revérification et une source en échec). Côté serveur, les lectures qui ne passent pas par les constats (suivi, historique, revérifications, machines, intrusions, analyses, fiches) prennent ce périmètre en argument obligatoire : une page qui l'oublierait ne compilerait pas. Réglages › Accès dit ce que voit chaque passkey, et chaque session ouverte par elle porte son dossier.
- **Tentatives** : au-delà de 10 échecs en 5 minutes (mot de passe, code ou passkey), l'adresse attend la fin de la fenêtre ; une adresse IPv6 compte pour son /64. Une adresse garde au plus 4 demandes de connexion en cours. Derrière un proxy de la même machine, ou d'un réseau listé dans `ARGONIS_TRUSTED_PROXIES`, l'adresse retenue est la dernière de `X-Forwarded-For` qui n'est pas un proxy. Quand plus de 4 096 adresses sont suivies, les nouvelles partagent le compteur de leur réseau (/24 en IPv4, /48 en IPv6).
- **Envois** : ceux du dashboard exigent l'en-tête `HX-Request` (qu'un autre site ne peut pas poser) et sont refusés si le navigateur les signale venus d'un autre site (`Sec-Fetch-Site`).

## Mot de passe

`ARGONIS_PASSWORD` (ou `ARGONIS_PASSWORD_FILE`) dans `/etc/argonis/web.env` protège le dashboard par HTTP Basic (utilisateur `argonis`, scripts compris), tant qu'aucune passkey n'existe pour **le domaine déclaré du dashboard**. Une passkey `localhost` (tunnel SSH) ne le coupe jamais.

Dès qu'une passkey existe pour ce domaine, le mot de passe est refusé à toutes les adresses, sauf avec `ARGONIS_PASSWORD_FALLBACK=true`. Ce repli ajoute un lien « connexion par mot de passe » sur la page de connexion ; une session par mot de passe ne peut ni révoquer une passkey ni en ajouter une sans code. Le formulaire d'enregistrement d'une passkey le dit avant. Pour revenir au mot de passe : `sudo argonis passkey revoke <id>`, ou le repli.

Le cookie de session n'est posé qu'en HTTPS. Servi en HTTP simple (`http://<ip>:8484`), le dashboard redemande le mot de passe par l'invite du navigateur (HTTP Basic), qui le renvoie ensuite à chaque requête, en clair sur le réseau. Préférez un proxy inverse en HTTPS, un VPN ou un tunnel SSH. Les filtres de dossier et d'étiquette, eux, tiennent aussi en HTTP.

## Application desktop et appairage

L'[application desktop](../desktop/README.md) lit Argonis à distance sans passer par le dashboard web. L'API qu'elle utilise est décrite dans [api.md](api.md).

- **Activer** : répondez **Oui** à « Activer l'accès pour l'application desktop ? » dans l'assistant (`sudo argonis setup`), ou mettez `ARGONIS_API_LISTEN=0.0.0.0:8486` dans `/etc/argonis/argonis.env` puis `sudo systemctl restart argonis-web`. Ce port peut être ouvert plus largement que celui des secondaires, puisque rien n'y est lisible sans appareil confirmé.
- **Appairer** : bouton **Appairer un appareil** dans le dashboard (ou `sudo argonis device pair`, qui affiche le QR code dans le terminal). Scannez le QR code ou collez le lien dans l'application. Il sert une seule fois et expire après 10 min.
- **Appareil limité à un dossier** : le menu « Voit » à côté du bouton (ou `sudo argonis device pair --dossier nom`) donne un appareil qui ne lit que les cibles de ce dossier, sans rien pouvoir modifier ni lire de toute la flotte ; son MCP passe par là et voit donc la même chose. La liste des appareils le signale.
- **Confirmer** : l'application et le dashboard affichent le même code à 6 chiffres. S'ils correspondent, cliquez **Confirmer** (ou `sudo argonis device approve <id>`).
- **Sécurité** : l'appareil génère sa clé age **post-quantique** (ML-KEM-768 + X25519) et n'envoie que la clé publique. Chaque connexion commence par un défi chiffré pour cette clé, et seul l'appareil peut y répondre. La session dure 15 min, et le certificat du serveur est épinglé dans le QR code. L'API ne renvoie que des synthèses, jamais les inventaires bruts ni les secrets ; l'appareil peut aussi régler les alertes, connecteurs et mises à jour du serveur (voir [api.md](api.md)).
- **Révoquer** : bouton **Révoquer** du dashboard, `sudo argonis device revoke <id>`, ou « Oublier ce serveur » dans l'application. `sudo argonis device list` liste les appareils appairés.
