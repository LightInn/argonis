---
"argonis": minor
---

Redéployer dans Coolify depuis un geste : sur les gestes d'image et de reconstruction d'une ressource Coolify, un bouton « Redéployer « nom » dans Coolify » fait le geste sans ouvrir Coolify (la reconstruction se fait sans cache). Désactivé par défaut : Réglages › Connecteurs, un second jeton Coolify avec la seule permission « deploy » (le jeton de lecture ne sert jamais à agir) et l'interrupteur. La confirmation nomme la ressource et prévient qu'une application sans déploiement progressif est coupée le temps du redémarrage ; le collecteur exécute la demande, suit le déploiement jusqu'à sa fin et relance une analyse ; le résultat s'affiche sur le geste, et le journal de Réglages › Connecteurs dit qui a demandé quoi, quand, et ce qu'il en est advenu. Jamais proposé à une session en lecture seule.
