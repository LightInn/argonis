---
"argonis": minor
---

Sécurité des ports publics : la page Accès liste les sessions ouvertes du dashboard et permet de les fermer (aussi `argonis passkey sessions`), et se lit sans paragraphe. Chaque port n'accepte plus que 64 connexions simultanées par adresse. La réception des secondaires refuse une machine inconnue avant de lire sa requête, borne l'enregistrement à 64 Ko, les petites requêtes à 1 Mo et l'inventaire décompressé à 128 Mo (un à la fois, sous la mémoire permise au processus web), et coupe les messages d'échec dans le journal. Une rafale de connexions venue de nombreuses adresses n'évince plus la connexion en cours et ne fait plus grossir la table des échecs. Nouvelle page docs/securite.md.
