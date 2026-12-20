---
"argonis": minor
---

**K3s :** installé en service sur un nœud k3s ou RKE2 (principal ou secondaire), Argonis inventorie aussi les pods de ce nœud, sans réglage (`ARGONIS_K3S=auto|true|false`). Chaque nœud ne rapporte que ses propres pods, et leurs images sont exportées du containerd du nœud par `k3s ctr` (le registre reste le recours). Docker peut tourner à côté, y compris sous k3s `--docker` (un conteneur n'est compté qu'une fois). Le nœud laisse ses pods à un Argonis qui lit déjà tout le cluster depuis un pod, et le principal ne lit plus le k3s d'une instance Incus qui a son propre secondaire. **Kubernetes :** les services publiés par un Ingress comptent comme exposés (le chart Helm lit désormais les Ingress).
