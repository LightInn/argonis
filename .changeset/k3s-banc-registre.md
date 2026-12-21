---
"argonis": patch
---

**Images refusées par leur registre dans Kubernetes :** le geste ne propose plus d'ajouter les identifiants à `registries.yaml` avec `tee -a`, qui créait une seconde clé `configs` et faisait perdre à k3s ses identifiants existants. Sur un nœud, il montre la ligne à ajouter sous `configs` et ouvre le fichier avec `sudoedit`, puis relance `k3s`, ou `k3s-agent` sur un agent (et `rke2-server`, `rke2-agent` pour RKE2). Avec le chart, il nomme les `imagePullSecrets` des pods dans `rbac.pullSecrets` (`helm get values` d'abord : `--set` remplace la liste). Sans secret, il propose `kubectl create secret docker-registry`, qui ne remplace jamais un secret existant. Les secrets de registre sont relus à chaque analyse, et le chart relance le pod quand `rbac.pullSecrets` change.
