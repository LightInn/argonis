---
"argonis": patch
---

Intrusion : les connexions SSH d'une machine virtuelle Incus (un nœud k3s, souvent) sont enfin contrôlées. Son journal de systemd est lu par l'API de fichiers de son agent, puis par le journalctl de l'hôte ; rien n'est exécuté dans la VM. Les fichiers du journal système sont lus du plus récent au plus ancien, au plus quatre et 128 Mo par passage. Ils sont copiés sur le disque de l'hôte (à côté de la base), jamais en mémoire, puis effacés. Avec les réglages par défaut de journald, le fichier actif tient toujours dans ce budget ; sinon le contrôle reste impossible et le motif dit le réglage qui le rend lisible (`SystemMaxFileSize=128M` dans le journald.conf de la VM).

Après une mise à jour d'Argonis qui fait suivre un nouveau genre d'élément, la ligne mise à relire reste surveillée jusqu'à la validation : un changement avant la validation est un écart ordinaire. S'il disparaît avant la validation, il sort de la liste à relire (on ne fait pas valider ce qui n'existe plus), mais son signal « Disparu » reste ouvert jusqu'à ce que vous le régliez.
