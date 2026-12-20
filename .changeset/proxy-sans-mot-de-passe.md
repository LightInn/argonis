---
"argonis": patch
---

Sécurité : sans passkey ni mot de passe, un dashboard qui écoute en local n'entre plus sans connexion qu'en direct (tunnel SSH, navigateur de la machine). Derrière un proxy inverse sur la même machine (Caddy, nginx), il était ouvert à tout visiteur ; il demande maintenant la première passkey, avec un code émis sur le serveur.
