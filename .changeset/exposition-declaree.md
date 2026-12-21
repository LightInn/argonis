---
"argonis": minor
---

Exposition déclarée ou constatée : une base qui écoute sur toutes les interfaces ne donne plus de faux urgent derrière un pare-feu, sur un pont privé ou sur un nœud k3s.
- L'étiquette `exposition:interne` ou `exposition:internet` l'emporte : sur une cible, ou sur la machine pour elle et ses conteneurs, à la main ou par une règle (`exposition:interne=node:db1`). Une machine déclarée interne n'a plus de geste « Fermer », et ses failles ne comptent plus comme exposées.
- Sans déclaration, le collecteur envoie les adresses de la machine, lues dans `/proc/net`, et le cloud qui l'héberge, lu dans `/sys/class/dmi/id`. Quand aucune adresse n'est publique (réseau privé, ULA, Tailscale) hors d'un cloud à NAT 1:1 (AWS, GCP, Azure, Oracle, IBM Cloud, Outscale…), « Fermer … à Internet » devient « Vérifier si … est joignable d'Internet ». Ce geste n'est pas urgent et n'a pas de commande : il dit comment vérifier depuis l'extérieur et quelle étiquette poser. Les failles restent exposées : seule une déclaration change l'exposition.
- La fiche de la cible montre son exposition et les adresses de sa machine.
