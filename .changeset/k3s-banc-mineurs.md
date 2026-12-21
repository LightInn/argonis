---
"argonis": patch
---

**k3s, relevé sur un vrai cluster :**
- Le geste de k3s nomme aussi les nœuds sans Argonis, avec la version que la liste des nœuds donne pour leur kubelet, et sa commande pose la cible quand elle est connue : la version exacte si elle porte sa révision k3s (`INSTALL_K3S_VERSION=v1.33.7+k3s2`), sinon le canal de sa branche (`INSTALL_K3S_CHANNEL=v1.33`), qui donne la dernière révision publiée.
- Une release posée par un objet `HelmChart` de k3s (contrôleur Helm, ou dossier `manifests`) n'est plus décrite comme « installée à la main » avec `helm upgrade`, que le contrôleur déferait : le geste dit de changer l'objet (`kubectl -n kube-system edit helmchart <nom>`, ou son fichier). Le chart lit pour cela les Jobs `helm-install-*` (droit `list` sur `jobs`).
- Un pod dont le nœud n'arrive pas à tirer l'image (`ImagePullBackOff`) est signalé par un avertissement au lieu d'être tu.
- Un nœud qui laisse ses pods à l'Argonis du chart ne déclare plus les autres nœuds « sans Argonis ».
- Textes : « aucun de ses nœuds ne la dit » quand la version de k3s n'est pas connue, « leurs pods » pour plusieurs nœuds sans Argonis, et plus de « banc · » sans rien après dans À faire.
- Fermer Redis ou Valkey à Internet : la ligne `bind` est ajoutée après un retour à la ligne, pour ne jamais se coller à la dernière directive du fichier.
