---
"argonis": minor
---

**Docker, k3s ou Incus arrivés après Argonis :**
- `ARGONIS_DOCKER` accepte `auto`, la nouvelle valeur par défaut, que l'assistant écrit désormais : Docker est lu dès qu'il est là, même installé après Argonis. Il en va de même pour `ARGONIS_INCUS` et `ARGONIS_K3S` en `auto` : leur arrivée est vue en 10 secondes et lance une analyse, sans redémarrage.
- Une source présente mais coupée par la configuration devient un geste d'entretien, avec sa commande. Les cas couverts : `ARGONIS_DOCKER=false` alors que Docker tourne (« Docker tourne sur srv1 mais n'est pas lu (21 conteneurs) »), `ARGONIS_K3S=false` sur un nœud qu'aucun chart ne lit, `ARGONIS_INCUS=false`, et Coolify qui tourne sans être relié. La commande ne change que la ligne `…=false`, puis redémarre le service.
- L'assistant ne change pas un `ARGONIS_DOCKER=false` déjà en place sans le demander : « Lire les conteneurs Docker ? » est posée en reconfigurant, et aussi en gardant la configuration quand Docker tourne. Sans question (`--yes`), la fin de l'installation le signale avec la ligne à changer.
- Après un setup qui change les sources lues (Docker, Coolify), l'analyse part aussitôt au lieu d'attendre son heure, et l'Aperçu montre son avancement. Il en va de même au redémarrage du collecteur après un changement de configuration à la main.
- Fin de l'assistant : « Mettre à jour en gardant la configuration » ne parle plus d'un premier inventaire, et ne renvoie plus à la commande qu'on vient de lancer.
- L'avancement d'une analyse n'affiche plus d'étape « Coolify » quand Coolify n'est pas relié.
