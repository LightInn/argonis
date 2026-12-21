---
"argonis": patch
---

Contrôle d'intrusion : avant, un seul élément illisible dans `/etc/cron.d`, `/etc/systemd/system`, `/etc/sudoers.d` ou un `authorized_keys` rendait tout le contrôle « impossible ». C'était un lien en boucle ou un fichier de plus d'un Mo, sur l'hôte comme dans une instance. Une tâche planifiée posée à côté passait alors inaperçue.

Désormais :

- le contrôle lit tous les autres fichiers ;
- l'élément illisible devient lui-même un signal de gravité haute (« /etc/cron.d/x : lien en boucle, illisible ») ;
- les conteneurs Incus se lisent depuis l'hôte, sous leur racine : liens confinés au conteneur, fichiers normaux seulement, taille bornée, délai par opération ;
- une machine non vérifiée ne promet plus d'être « complétée au prochain passage » : la page dit qu'un signal peut manquer tant que la cause reste.

Sur une instance, les remèdes, les commandes de vérification et les conseils « si ce n'est pas vous » se lancent depuis l'hôte (`incus exec <instance> -- sh -c '…'`, `pct exec <id> -- sh -c '…'`), sur la page, dans l'API et dans l'alerte. Une valeur lue sur la machine (chemin, compte, unité) qu'un shell interpréterait n'entre jamais dans une commande : un gabarit la remplace (`<compte exact>`, `<chemin exact>`…), et un nom choisi par un intrus ne s'exécute pas, sous sh, bash, zsh ou fish. « Pour revenir en arrière », qui répétait la première étape, disparaît de la page.
