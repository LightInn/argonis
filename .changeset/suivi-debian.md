---
"argonis": minor
---

**Suivi de sécurité Debian :** Argonis lit chaque jour le suivi de sécurité de Debian (réglage « Suivi de sécurité Debian », `ARGONIS_DEBIAN_TRACKER_URL=off` pour le couper) et range les failles sans correctif que Debian ne corrigera pas, reporte ou juge mineures, avec sa raison : « Debian ne corrigera pas : impact mineur. » Jamais pour une faille exploitée en vrai ou probablement exploitée (EPSS ≥ 10 %), une cible exposée, le noyau qui tourne ou un service qui écoute. Le fichier (100 Mo) est lu en flux après l'envoi des alertes, en 5 minutes au plus. Sur l'hôte Debian 13 de référence, les failles pertinentes hors noyau passent de 427 à 84.

**Raisons :** chaque raison de masquage tient en une phrase courte (« Conteneur arrêté : rien ne s'exécute. »).
