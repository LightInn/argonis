---
"argonis": minor
---

**Nœuds Kubernetes :** en plus de k3s, Argonis installé en service reconnaît les nœuds RKE2, k0s, MicroK8s et kubeadm (containerd) : kubeconfig de l'administrateur ou du kubelet, pods de ce nœud seulement, images exportées par le `ctr` de la distribution. Sous CRI-O, les images viennent du registre.
