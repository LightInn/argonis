---
"argonis": patch
---

**Confidentialité :** dans la commande d'un conteneur ou d'une image, les secrets que leur nom d'option ou de variable annonce (`--requirepass`, `API_TOKEN=`) sont masqués et les `ARG` d'un Dockerfile retirés avant d'être enregistrés ou envoyés au principal.
