---
"argonis": patch
---

Un secondaire suit la version de son principal dès son premier échange avec lui (envoi d'inventaire ou relève des tâches, chaque minute), et non plus à la fin d'un tour d'inventaire complet. Il attend l'issue de sa mise à jour : un échec, ou une mise à jour qui n'installe rien, est retenté à l'intervalle suivant, et sa raison part au principal. Le principal l'affiche à côté de « plus ancien que le principal » (page Intrusions) et dans le geste « Argonis en retard ». Un principal ne fait plus réanalyser à un secondaire plus ancien les images qu'il a déjà envoyées. Avec un principal en v0.20.0, un secondaire v0.19.0 refaisait toutes ses images avec son ancien scanner avant de suivre, soit plus d'une heure sur une machine chargée, et ces inventaires étaient ensuite pris pour le nouveau format. Un secondaire v0.20.0 ou plus ancien suit désormais à la fin de son prochain tour, qui reste court ; une fois à jour, il relit ses images une fois dans le nouveau format.
