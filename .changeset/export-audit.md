---
"argonis": minor
---

Export d'audit : chaque constat exporté (CSV, JSON, `argonis export`, lien de la page Failles) dit son dossier, son cluster, ses étiquettes et sa décision de suivi (justification, échéance, date et auteur : la passkey, le mot de passe ou l'appareil qui l'a prise). L'état en Markdown gagne « Décisions » et « Corrigé du … au … » (`--depuis AAAA-MM-JJ`, trente jours par défaut). Les liens d'export de Failles et le fichier `.md` de Projets reprennent le dossier et l'étiquette affichés : le CSV d'une page filtrée ne sort plus tout le parc. Une passkey limitée à un dossier n'exporte que lui.
