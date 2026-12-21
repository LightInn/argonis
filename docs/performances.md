# Performances

Argonis tourne sur les machines qu'il surveille : il doit coûter peu. Chaque mesure a un budget qui échoue comme un test ([Développement](developpement.md#budgets-de-performance)).

**Collecteur.** Le téléchargement des fiches de failles se fait en parallèle (16 requêtes à la fois, `Workers` du collecteur) : une base vide se remplit en quelques minutes au lieu de plus d'une heure. Les fiches arrivent une à une dans la base : une analyse interrompue reprend où elle s'était arrêtée. Une fiche qui échoue n'empêche ni les autres ni les étapes suivantes (KEV, EPSS, alertes) : elle est signalée en avertissement et retentée au passage suivant.

**Dashboard.** Les failles ne sont pas recalculées en SQL à chaque page. Le processus web garde en mémoire un **instantané** de tous les constats (priorité, pertinence et impact calculés une fois par faille), reconstruit seulement quand les données changent : des déclencheurs SQLite incrémentent un compteur de génération à chaque écriture du collecteur, relu au plus toutes les 250 ms. Pendant la reconstruction (environ 0,2 s sur une grosse base), l'ancien instantané continue de servir.

Chaque page rendue est gardée (clé : version de l'instantané + adresse), compressée une fois et servie avec un `ETag` (réponse 304 si le navigateur l'a déjà). Les listes sont paginées par 50 lignes (« Afficher les suivantes ») et le formulaire de suivi n'est chargé qu'à l'affichage de sa ligne. Sur un grand parc, Projets replie les groupes au-delà de 200 cibles et les machines au-delà de huit.

Mesures sur une base réaliste (`go test ./internal/web -bench Pages` : 6 machines, 150 cibles, 45 images, 4 000 failles connues) :

| Page | Avant l'instantané | Premier rendu | Depuis le cache |
|---|---|---|---|
| Vue d'ensemble | 2 730 ms | ~7 ms | ~0,2 ms (état des machines relu à chaque fois) |
| Failles | 2 510 ms | ~4,5 ms | ~20 µs |
| Failles, tout afficher | 1 163 ms | ~4,4 ms | ~20 µs |
| Recherche | 971 ms | ~3,7 ms | ~20 µs |
| Cible | 549 ms | ~3,5 ms | ~18 µs |
| Après une écriture du collecteur | ~7,7 s | ~0,2 s (en tâche de fond) | — |

Côté serveur, une page déjà vue est servie 10 000 à 120 000 fois plus vite qu'avant l'instantané, et une page jamais vue 150 à 550 fois plus vite. Viser ×1 000 dès le premier rendu voudrait dire 2,5 ms : c'est déjà à peu près le temps d'écrire 50 lignes de HTML et de les compresser. Et dans le navigateur, ×1 000 sur 2,5 s ferait 2,5 ms de bout en bout, sous la durée d'une seule image affichée (~16 ms) : le temps ressenti est désormais celui du réseau et de l'affichage. Ce qui restait à gagner l'a été : navigation sans rechargement (`hx-boost`), réponses gzip, 304.
