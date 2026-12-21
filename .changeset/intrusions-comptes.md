---
"argonis": patch
---

**Intrusions :** la page compte partout en éléments. L'en-tête d'une machine disait « 12 à relire » et sa liste « 11 à regarder un par un », car une ligne peut porter plusieurs éléments (le port 22 en IPv4 et en IPv6). La liste et le message après validation disent maintenant 12. Une machine surveillée dont des éléments attendent encore n'est plus comptée « à valider » dans le résumé du parc : elle y est « surveillée » (API : état `monitored` et compte `fleet.monitored`, ajoutés). Sans lot au-dessus, le titre « À regarder un par un » ne se répète plus.
