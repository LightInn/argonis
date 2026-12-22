---
"argonis": minor
---

Kubernetes : les applications publiées par la Gateway API (HTTPRoute, GRPCRoute, TLSRoute, TCPRoute) ou par une IngressRoute de Traefik sont vues comme exposées, avec la route et la Gateway en preuve, et leur contrôleur aussi, même derrière un répartiteur extérieur au cluster. L'annotation `argonis.io/exposition` d'une Gateway tranche ; un droit de lecture manquant est dit.
