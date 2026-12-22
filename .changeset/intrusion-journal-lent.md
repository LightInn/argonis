---
"argonis": patch
---

Intrusions : la lecture du journal de systemd aboutit sur une machine chargée, et dit la vraie cause sinon.

- Le passage refait après une mise à jour partait en même temps que l'analyse complète. `journalctl`, à la priorité minimale dans un service plafonné à un CPU, n'y recevait presque plus de temps : il était arrêté au bout d'une minute, et la page disait « le journal de systemd n'est pas lisible d'ici : journalctl : signal: killed ». Le passage attend maintenant la fin de l'analyse, et la lecture attend qu'une analyse en cours rende la main.
- Une lecture du journal est bornée à 3 minutes au lieu d'une, pour l'hôte comme pour les instances Incus. Ces dernières n'avaient pas de borne propre et mangeaient tout le budget du passage.
- Si la lecture n'aboutit pas quand même, le motif dit pourquoi : « lecture trop longue : journalctl arrêté après 3 min », ou « journalctl tué par le système », sans doute faute de mémoire. Elle n'est plus relancée sans motif ni fichier par fichier, ce qui coûtait plus encore. Le passage est refait 15 minutes plus tard, trois fois au plus, sur le principal comme sur un secondaire, au lieu d'attendre le lendemain.
