# Sécurité d'Argonis

## Modèle de menace

1. Argonis lit en root l'hôte, Docker et Kubernetes : qui contrôle son collecteur contrôle la machine. Le collecteur n'écoute sur aucun port.
2. Ce qui écoute vit dans `argonis-web`, sans privilèges : le dashboard (8484), l'API desktop (8486, TLS) et la réception des secondaires (8485, TLS). Il ne fait que lire la base et y déposer des demandes, que le collecteur valide.
3. Attaquant visé : quelqu'un sur le réseau, sans compte, qui peut joindre ces ports.
4. Le dashboard s'ouvre par passkey (WebAuthn) ou par mot de passe, tant qu'aucune passkey n'existe pour son domaine déclaré. Sans l'un ni l'autre, il ne répond qu'en local.
5. Un appareil appairé (application desktop) a les droits du dashboard : il lit les synthèses, trie les failles et change les réglages.
6. Un secondaire ne peut qu'envoyer son propre inventaire, signé par sa clé Ed25519. Le principal ne lui renvoie que des tâches d'une liste fermée, jamais de commande.
7. Un secondaire compromis peut mentir sur ses paquets et masquer ses propres failles. Il ne peut ni toucher aux cibles des autres machines ni faire tomber le principal (tailles, connexions et décodage bornés).
8. Les secrets (jetons de webhooks, clés d'API Coolify) restent en base, le mot de passe dans `/etc/argonis/web.env`. Ils ne sortent ni dans le HTML, ni dans l'API, ni dans les journaux.
9. Qui obtient un accès root sur le principal ou la base SQLite a tout. Argonis ne s'en protège pas.
10. La disponibilité face à une attaque distribuée (beaucoup d'adresses) relève du réseau en amont (pare-feu, proxy), pas d'Argonis.

## Ce qui est protégé

| Surface | Protection |
| --- | --- |
| Connexion au dashboard | Passkey liée au domaine. Première passkey seulement avec un code à usage unique émis en root sur le serveur (`argonis passkey add`, 15 min). |
| Sessions | Cookie `HttpOnly`, `Secure`, `SameSite=Lax`. Jeton haché en base. 7 jours sans visite, 30 au plus. Liste et fermeture dans **Réglages → Accès** ou par `argonis passkey sessions`. |
| Envois du dashboard | En-tête `HX-Request` obligatoire et `Sec-Fetch-Site` vérifié (CSRF). CSP sans script ni style en ligne, `X-Frame-Options: DENY`, `nosniff`. |
| Tentatives | 10 échecs en 5 min par adresse (IPv6 : par /64). Comparaisons en temps constant. Codes et jetons de 128 bits ou plus. |
| Connexions | 64 connexions simultanées au plus par adresse (IPv6 : par /64) sur chaque port, hors connexions de la machine et des proxys listés dans `ARGONIS_TRUSTED_PROXIES` : un proxy porte les connexions de tous les visiteurs. Délais de lecture et d'écriture sur chaque serveur. |
| Appareils appairés | Code d'appairage à usage unique, confirmation humaine par un code à 6 chiffres, puis défi chiffré pour la clé age (post-quantique) de l'appareil à chaque session (15 min). Certificat épinglé. |
| Secondaires | TLS 1.3 avec certificat épinglé. Requêtes signées et horodatées. Machine inconnue refusée avant lecture du corps. 64 Ko pour l'enregistrement, 1 Mo par requête, 64 Mo par inventaire (128 Mo décompressé), deux inventaires lus en même temps au plus, un seul par machine et adresse, un seul par adresse (429 au-delà), avant la vérification de la signature, et rendus 2 min après au plus (corps au compte-gouttes) ; un seul décodé à la fois. |

## Ce qui ne l'est pas

- **HTTPS du dashboard** : Argonis sert le dashboard en HTTP. Mettez-le derrière un proxy inverse en HTTPS, ou passez par un tunnel SSH. Les passkeys l'exigent de toute façon, hors `localhost`.
- **Mot de passe** : HTTP Basic, sans second facteur. Il reste accepté, à toutes les adresses, tant qu'aucune passkey n'existe pour le domaine déclaré du dashboard. Une passkey `localhost` (tunnel SSH) ne le coupe pas. Après la coupure, il ne vaut plus qu'en secours, avec `ARGONIS_PASSWORD_FALLBACK=true`.
- **Appareil appairé volé** : il garde ses droits jusqu'à sa révocation dans **Réglages → Machines**. Sa clé privée reste sur le poste, protégée par les droits de son fichier.
- **Déni de service distribué** : les limites sont par adresse. Une attaque venue de nombreuses adresses peut saturer les ports publics. Ne publiez que les ports nécessaires. Sur la réception des secondaires, quelques adresses qui connaissent le nom d'une machine peuvent retarder les inventaires de toutes : leur signature ne se vérifie qu'une fois le corps lu.
- **Contenu des inventaires** : Argonis croit ce que lui envoient les secondaires. Il ne prouve pas qu'un paquet absent l'est vraiment.

## Passkey perdue

1. Sur le serveur : `sudo argonis passkey add`. Le code affiché ouvre une session avec une nouvelle passkey (page de connexion, « Passkey perdue ? Ajoutez-en une avec un code »).
2. **Réglages → Accès** : révoquez la passkey perdue (ses sessions sont fermées), puis fermez les autres sessions.

Sans navigateur :

```sh
sudo argonis passkey list              # passkeys et identifiants
sudo argonis passkey revoke <id>       # révoque une passkey et ferme ses sessions
sudo argonis passkey sessions          # sessions ouvertes du dashboard
sudo argonis passkey sessions --close-all
```
