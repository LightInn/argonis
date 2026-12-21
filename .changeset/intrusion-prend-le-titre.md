---
"argonis": minor
---

Intrusions : tant qu'un signal haut ou critique est ouvert, il prend le titre de l'Aperçu (« Une clé SSH inconnue sur root de srv1 ») avec un seul bouton, « Voir le signal » ; le paysage est en alerte et les failles passent en dessous. Une clé SSH ajoutée sur root est critique (elle donne la machine entière, comme un second compte root), et l'alerte d'une clé sur root ou d'un nouveau compte part en priorité ntfy la plus haute (5), comme une faille urgente. Sur la page Intrusions, un signal tient en quelques lignes (plus d'« avant : absent » pour un ajout, une seule façon de dire « c'est moi », suivi replié), la page se relit seule à la fin d'un passage (après « Contrôler maintenant », ou pendant qu'on la lit), les unités systemd d'Argonis lui-même sont reconnues d'origine, et les comptes disent ce que l'œil voit (le port 22 en IPv4 et IPv6 compte pour une ligne).
