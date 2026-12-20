---
"argonis": minor
---

**Rapport de la semaine :** un message par semaine vers les destinations d'alerte (ou une destination dédiée), même quand tout va bien : ce qui a été corrigé et ce qui est apparu, les gestes qui restent (les urgents nommés, le reste compté), ce qui attend l'éditeur, les machines silencieuses ou au contrôle d'intrusion non vérifié, les signaux d'intrusion à examiner, et « Rien à faire » quand c'est vrai. Jour, heure, activation et destination se règlent dans **Paramètres → Alertes** (`ARGONIS_REPORT`, `ARGONIS_REPORT_DAY`, `ARGONIS_REPORT_HOUR`, `ARGONIS_REPORT_WEBHOOK`), où **Envoyer le rapport maintenant** l'envoie tout de suite. Chaque destination note le rapport reçu : une destination en panne est retentée seule, une fois par heure, jusqu'au créneau suivant. L'API ajoute `POST /api/v1/settings/report` et `report` dans `GET /api/v1/settings`.

**Alertes moins bruyantes :** les failles nouvelles se rangent sous le geste du plan d'action qui les corrige. Une mise à jour qui corrige cent failles fait une seule alerte (au même format, « corrige 100 failles nouvelles, dont … »), et un geste déjà annoncé n'est plus réannoncé quand une faille s'y ajoute, sauf s'il devient plus pressant ou revient après avoir été fait. Le JSON générique ajoute `gesture` à ces alertes.

Le relecteur de réglages note l'heure avant de lire la base : une demande du dashboard (test du connecteur, catalogue des dépôts) faite pendant la lecture attend la configuration suivante au lieu d'être servie avec l'ancienne.
