---
"argonis": patch
---

K3s en conteneur (k3d, image `rancher/k3s`) : `k3s ctr` y échoue ; Argonis essaie alors le lien `ctr` du nœud et retient la commande qui marche, au lieu de retélécharger chaque image depuis son registre. Essais réels contre k3s, k0s et containerd décrits dans `docs/conception/essais-kubernetes.md`.
