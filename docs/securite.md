# Sécurité d'Argonis

Argonis voit tout votre parc : ses paquets, ses failles, ses ports ouverts. Cette page dit ce qu'il protège, ce qu'il ne protège pas, et quoi faire si vous perdez l'accès.

## Ce qu'Argonis protège

- **Votre serveur.** Le collecteur, qui lit la machine en root, n'écoute sur aucun port. Ce qui est joignable (dashboard, application desktop, secondaires) tourne sous un compte sans privilèges, qui lit la base et ne peut que déposer des demandes.
- **L'entrée du dashboard.** On y entre par passkey. La première ne s'enregistre qu'avec un code à usage unique tapé sur le serveur (`sudo argonis passkey add`), et une passkey ne vaut que pour le domaine du dashboard. Un mot de passe reste possible tant qu'aucune passkey n'existe pour ce domaine.
- **Les sessions.** Le cookie n'est lisible ni par les scripts ni par les autres sites. Une session dure 7 jours sans visite, 30 au plus. Vous les voyez et les fermez dans **Réglages › Accès**.
- **Les essais au hasard.** Au-delà de 10 échecs en 5 minutes, une adresse attend. Les connexions et les envois sont bornés par adresse.
- **La trace.** Le journal des accès (**Réglages › Accès**) note les connexions, les échecs et les passkeys ajoutées ou révoquées. Une passkey ajoutée, ou une connexion depuis une adresse jamais vue, vous est signalée en alerte (`#ACCES`).
- **Ce que vous montrez.** Une passkey de lecture (**Réglages › Accès**, ou `sudo argonis passkey add --lecture`) laisse un collègue voir l'état du parc, sans réglages ni suivi ; le serveur refuse toute modification.
- **Vos secrets.** Jetons de webhook, clés Coolify et mot de passe ne sortent jamais dans les pages, l'API ou les journaux.
- **Les autres machines.** Un secondaire n'envoie que son propre inventaire, signé de sa clé, sur un lien TLS épinglé. Il ne reçoit jamais de commande, seulement des tâches d'une liste fermée.

## Ce qu'il ne protège pas

- **Un dashboard en HTTP sur Internet.** Argonis sert le dashboard en HTTP. Ouvert tel quel sur une adresse publique, le mot de passe y passe en clair et les passkeys n'y marchent pas. **Réglages › Accès** le dit, et donne la marche à suivre (ci-dessous).
- **Un proxy qui n'ajoute aucun en-tête.** Sans passkey ni mot de passe, un dashboard qui écoute en local laisse entrer qui est sur la machine. Argonis reconnaît un proxy inverse à ses en-têtes et lui demande la connexion, mais un `proxy_pass` nginx nu ou un relais TCP (socat, stunnel) passe pour un visiteur local. Derrière un proxy, un mot de passe ou une passkey est la seule vraie protection.
- **Le mot de passe.** Il n'a pas de second facteur. Coupez-le en enregistrant une passkey pour le domaine du dashboard ; une passkey `localhost` (tunnel SSH) ne le coupe pas.
- **Un appareil appairé volé.** L'application desktop a les droits du dashboard jusqu'à sa révocation (**Réglages › Machines**).
- **Un accès root à la machine ou à sa base.** Qui l'a, a tout. Argonis ne s'en protège pas.
- **Une attaque venue de milliers d'adresses.** Les limites sont par adresse. Ne publiez que les ports utiles ; la réception des secondaires (8485) peut se restreindre à leurs adresses.
- **Un secondaire compromis.** Il peut mentir sur ses propres paquets et cacher ses failles. Il ne touche pas aux autres machines.

## Mettre le dashboard à l'abri

Choisissez une des trois voies ; `sudo argonis setup` sait régler les deux premières.

| Voie | Écoute (`/etc/argonis/argonis.env`) | Ensuite |
| --- | --- | --- |
| Tunnel SSH seul | `ARGONIS_LISTEN=127.0.0.1:8484` | `ssh -L 8484:localhost:8484 root@serveur`, puis `http://localhost:8484` |
| Caddy, avec un domaine | `ARGONIS_LISTEN=127.0.0.1:8484` | Caddyfile : `argonis.exemple.fr { reverse_proxy 127.0.0.1:8484 }` |
| Proxy de Coolify (Traefik) | `ARGONIS_LISTEN=172.17.0.1:8484`, et `ARGONIS_TRUSTED_PROXIES=172.16.0.0/12` dans `web.env` | configuration dynamique vers `http://host.docker.internal:8484` (modèle dans **Réglages › Accès**) |

Avec un domaine, réglez aussi **Adresse du dashboard** (`https://argonis.exemple.fr`), puis enregistrez une passkey depuis cette adresse. Un certificat auto-signé ne remplace pas ces voies : les navigateurs refusent les passkeys sur un certificat non reconnu et sur une adresse IP.

## Si vous perdez l'accès

| Situation | Que faire |
| --- | --- |
| Passkey perdue, nouvel appareil | `sudo argonis passkey add`, puis sur la page de connexion : « Passkey perdue ou nouvel appareil : en ajouter une avec un code ». Révoquez ensuite l'ancienne dans **Réglages › Accès**. |
| Mot de passe refusé depuis l'ajout d'une passkey | C'est voulu. Connectez-vous par passkey. Pour revenir au mot de passe : `sudo argonis passkey revoke <id>`, ou `ARGONIS_PASSWORD_FALLBACK=true` dans `/etc/argonis/web.env`. |
| Les passkeys ne marchent pas à cette adresse | La page de connexion dit pourquoi. Passez par le domaine déclaré, ou par un tunnel SSH et `http://localhost:8484`. |
| « Les réglages enregistrés sont illisibles » sur la page de connexion | `sudo argonis settings repair` : le contenu illisible est mis de côté dans un fichier, les valeurs de `/etc/argonis/*.env` reprennent la main. Refaites ensuite ce qui avait été réglé depuis le dashboard. |
| Alerte `#ACCES` que vous n'expliquez pas | **Réglages › Accès** : révoquez la passkey inconnue, fermez les autres sessions. Sans navigateur : commandes ci-dessous. |
| Plus aucun accès au serveur | Argonis ne peut rien pour vous : passez par la console de votre hébergeur. |

```sh
sudo argonis passkey list                    # passkeys et identifiants
sudo argonis passkey revoke <id>             # révoque une passkey et ferme ses sessions
sudo argonis passkey sessions --close-all    # ferme toutes les sessions du dashboard
```

## Détail technique

- Envois du dashboard : en-tête `HX-Request` et `Sec-Fetch-Site` vérifiés (CSRF) ; CSP sans script ni style en ligne ; `X-Frame-Options: DENY`.
- Sans passkey ni mot de passe, un dashboard qui écoute en local laisse entrer sans connexion qui est sur la machine. Une requête qui porte un en-tête de proxy (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`…) est envoyée à la connexion ; un proxy qui n'en ajoute aucun (nginx avec un simple `proxy_pass`, socat, stunnel) ne se reconnaît pas. Derrière un proxy, une passkey ou un mot de passe est la seule vraie protection. Ailleurs, le dashboard reste fermé jusqu'à la première passkey.
- Connexions : 64 au plus par adresse (IPv6 : par /64) sur chaque port, hors machine et proxys de `ARGONIS_TRUSTED_PROXIES`, dont l'en-tête `X-Forwarded-For` donne l'adresse du visiteur.
- Application desktop : code d'appairage à usage unique, confirmation par un code à 6 chiffres, puis défi chiffré pour la clé age de l'appareil à chaque session ; certificat épinglé.
- Secondaires : TLS 1.3 épinglé, requêtes signées (Ed25519) et horodatées. Machine inconnue refusée avant lecture du corps ; 64 Mo par inventaire (128 Mo décompressé) ; deux lus en même temps, un par machine et adresse, rendus au plus 2 min après. Quelques adresses qui connaissent le nom d'une machine peuvent retarder les inventaires : la signature ne se vérifie qu'une fois le corps lu.
