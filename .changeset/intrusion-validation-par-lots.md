---
"argonis": minor
---

Intrusion : la référence d'un serveur déjà rempli se valide par lots. La page dit par exemple « 191 éléments en 9 lots, à valider d'un clic ; 11 à regarder un par un ». Les familles sont cochées d'avance et regroupées même si leurs éléments ne se suivent pas : ports publiés par Docker, connexions SSH d'un compte, fichiers de paquets modifiés (avec `dpkg --verify`), fichiers écrits sur place par dossier, groupes sans membre ni droit, éléments d'origine. Ce qui donne un accès sans être d'origine reste à relire seul, ligne par ligne : clés, sudoers, comptes, groupes qui ont des membres, PAM, sshd, ports ouverts qu'aucun conteneur ne publie.

Ce qui n'est pas coché attend sans empêcher la surveillance : il signale s'il change, et ce qui apparaît ensuite est un ajout ordinaire. Un lot se valide tel qu'il a été vu : si un élément y est apparu entre-temps, le lot est refusé et la page se relit.

Un fichier géré par ucf resté à la version précédente de son paquet (mise à jour en `--force-confold`) est « d'origine » sur preuve, c'est-à-dire la somme notée par ucf, jamais par ressemblance.

API, champs ajoutés : `monitored`, `pending_lots` et `lot` dans `GET /api/v1/intrusion`, et `keys` dans `POST /api/v1/intrusion/validate`.
