---
"argonis": minor
---

**À faire :** un geste de dépendances dit enfin quel paquet monter et en quelle version : « À monter : log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) », trois paquets au plus puis « et 4 autres ». Il ne parle plus de rafraîchir un lockfile quand aucun manifeste ni lockfile n'a été vu (archive `.jar` copiée dans l'image), et « Les 8 failles » range chaque faille sous son paquet. L'alerte d'un geste reprend cette ligne, et son lien mène au geste lui-même au lieu de la page À faire. Une revérification partielle dit ce qui est parti et ce qui reste (« les 2 exploitées sont corrigées ; reste log4j-core → 2.25.4 (4 failles) »), sans rouge quand le geste n'est plus urgent. L'API ajoute `packages[]` aux actions `deps`.
