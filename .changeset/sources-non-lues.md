---
"argonis": minor
---

**Une source qui ne répond pas est nommée.** Avant, une API Kubernetes en 403, un socket Docker ou Incus absent ou un jeton Coolify révoqué ne produisaient aucune cible : l'analyse restait « réussie » et l'Aperçu disait « rien d'urgent » alors que le parc n'était lu qu'à moitié.
- **Relevé par source :** chaque analyse note ce que chaque source a donné (Docker, Kubernetes, Incus, Proxmox, Coolify) et depuis combien d'analyses une source en échec n'a rien donné.
- **Geste « cibles non lues » :** il s'étend aux sources, avec la cause et la commande (« Kubernetes du cluster prod non lu depuis 2 analyses : 403 sur /api/v1/pods », ClusterRole du chart à réappliquer). Il couvre aussi les machines virtuelles Incus sans agent, dont les paquets ne sont pas lus, et un jeton Coolify refusé.
- **Aperçu :** il garde sa réserve (« Rien à corriger dans ce qui a été lu ») et nomme chaque source non lue. Le bilan des alertes fait de même.
- **Première analyse :** l'Aperçu affiche, au fil de l'eau, ce que chaque source a déjà donné, au lieu de « dans quelques minutes ».
- **`argonis status` :** une ligne par source.
- **Secondaires :** un secondaire d'une version antérieure ne fait pas ce relevé ; quand sa liste des conteneurs échoue, son message d'erreur est repris tel quel.
- **API (additif) :** l'action `unread` a la cause `source` et un champ `source`.
