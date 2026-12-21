---
"argonis": minor
---

**Suivi de sécurité d'Ubuntu :** les failles qu'Ubuntu ne corrigera pas (`ignored`) ou dont il reporte le correctif (`deferred`) sont rangées avec la raison d'Ubuntu, sous les mêmes garde-fous que Debian (jamais pour une faille exploitée, à EPSS ≥ 10 %, sur une cible exposée, un service qui écoute ou le noyau qui tourne). Une version d'Ubuntu en fin de support ne range rien : ses failles ne seront jamais corrigées. Ubuntu ne publiant pas d'export léger, Argonis lit seulement la fiche de chaque CVE sans correctif présente sur ses paquets Ubuntu : 200 au plus par analyse, espacées, relues chaque semaine. Réglage `connectors.ubuntu`, `ARGONIS_UBUNTU_TRACKER_URL=off` pour couper. Alpine, RHEL, AlmaLinux et Rocky ne sont pas lus : dans OSV, toutes leurs failles ont un correctif, une décision « ne corrigera pas » n'y rangerait rien.
