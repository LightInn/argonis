---
"argonis": patch
---

Passkeys : une passkey enregistrée par `http://localhost` (tunnel SSH) ne coupe plus le mot de passe. Seule une passkey du domaine déclaré du dashboard le coupe, et alors à toutes les adresses. Le formulaire d'enregistrement dit avant ce que la passkey changera. Quand le mot de passe est refusé, la page de connexion nomme les secours : `argonis passkey revoke` et `ARGONIS_PASSWORD_FALLBACK`. Les installations bloquées par une passkey `localhost` retrouvent leur mot de passe à la mise à jour.
