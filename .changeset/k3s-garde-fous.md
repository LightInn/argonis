---
"argonis": patch
---

**K3s :** sur un hôte Incus, le principal ne laisse les pods d'une instance à son secondaire que si ce secondaire envoie vraiment ; silencieux, arrêté ou désappairé, le principal relit les pods et le signale. Un nœud ne cède ses pods qu'à un vrai Argonis de cluster (image officielle en mode cluster, compte de service lié à un rôle de cluster quand c'est vérifiable), plus à n'importe quel pod qui porterait le label `app.kubernetes.io/name=argonis`.
