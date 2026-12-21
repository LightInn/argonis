---
"argonis": patch
---

**Exposition « à vérifier » : plus de bonus d'exposition.** Sur une machine sans adresse publique, un service qui écoute sur toutes les interfaces n'est plus compté comme exposé. Ses failles n'ont plus les 10 points de priorité de l'exposition, donc une faille exploitée de Redis ou de PostgreSQL ne passe plus en urgent et ne part plus en alerte #VULN parce que son port est ouvert sur un réseau privé. L'étiquette `exposition:internet` rend l'exposition. Les ports publiés des conteneurs ne changent pas. API : `exposed` faux pour ces constats.
