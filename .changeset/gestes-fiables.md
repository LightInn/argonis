---
"argonis": minor
---

**Plan d'action :** une image suivie par un tag flottant (`latest`, `stable`…) est comparée au registre par son condensat : une fois retéléchargée, « mettez à jour vers 1.37.5 (vous avez latest) » disparaît, et le geste ne revient (« Retélécharger l'image … ») que si le tag désigne une image plus récente que celle qui tourne. Une ressource Coolify qui lance l'image d'un éditeur (build pack « Docker Image », service d'un compose) n'est plus prise pour un projet à reconstruire. Chaque geste dit combien des failles qu'il corrige vous concernent (`relevant` dans l'API) ; ceux qui ne corrigent que du bruit passent en dernier, comme entretien, et l'accueil titre sur les gestes à faire plutôt que sur les critiques sans correctif.

**Bruit :** une faille que l'équipe sécurité de Debian classe « sans importance » pour son paquet est rangée avec cette raison, sauf exploitée en vrai.

**Secondaires :** le secondaire se signale au principal avant son premier inventaire, et tente de suivre la version du principal après un tour en échec. Pour une machine silencieuse, le principal dit ce qu'il en sait et quoi faire (`hint` dans l'API, dashboard, alerte) : version trop ancienne pour signaler ses échecs, service vivant mais sans envoi, aucun contact depuis l'enregistrement. L'analyse d'une image est bornée à vingt minutes : une image qui ne finit pas est notée en erreur et ne retient plus le reste du tour.
