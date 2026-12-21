---
"argonis": patch
---

Installation d'un secondaire sans terminal (cloud-init, Ansible, `ssh hôte '…'`) : `curl … | sudo sh -s -- secondaire --token …` installait un principal en ignorant le jeton et `--dry-run`, parce que le script lance `argonis setup --yes secondaire …` et que le rôle n'était lu qu'en premier argument. `argonis setup` lit maintenant le rôle où qu'il soit parmi les options. Un argument qu'il ne comprend pas (rôle mal écrit, second rôle, argument en trop, ou `principal` avec un jeton) arrête tout au lieu d'installer autre chose.
