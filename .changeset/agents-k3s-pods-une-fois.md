---
"argonis": patch
---

Chart Helm et Argonis en secondaire sur les agents k3s (le schéma de `docs/kubernetes.md`) : les pods d'un agent ne sont plus comptés deux fois. L'identité du kubelet d'un agent ne liste que les pods de son nœud et ne voit pas le pod du chart, l'agent ne pouvait donc pas lui céder ses pods. Le principal, qui reçoit les deux inventaires, écarte maintenant ces pods quand une machine appairée lit tout le même cluster depuis un pod (ni révoquée, ni silencieuse), et ne demande plus leurs images à l'agent. Les doublons partent au prochain envoi de l'agent, qui dit pourquoi ses pods manquent.
