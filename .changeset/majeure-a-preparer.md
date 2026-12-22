---
"argonis": minor
---

« À fusionner maintenant » ne propose plus de montée majeure ni de changement de série, même quand le CI de la PR est vert : elles vont dans « À préparer », avec la mention « majeure » et le lien vers les notes de version. Quand la série en cours a une version plus récente, c'est elle qui est proposée. Une PR n'est prête que si elle corrige une faille qui vous concerne, le reste est de l'entretien. Elasticsearch passe avant Kibana. L'API et le MCP disent l'ampleur de chaque montée (`leap`, `prepare`, `wait_for`).
