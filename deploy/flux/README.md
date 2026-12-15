# Argonis avec Flux (k3s / Kubernetes)

Ces fichiers se déposent dans votre dépôt GitOps (par exemple `clusters/prod/argonis/`).
Flux installe le chart Helm publié sur GHCR et **suit les nouvelles versions tout seul** :
la plage de versions du `HelmRelease` accepte les mises à jour mineures et correctives
sans intervention ; les changements majeurs passent par une demande de fusion.

```
flux-system/
  clusters/prod/argonis/
    namespace.yaml
    helmrepository.yaml
    helmrelease.yaml
    kustomization.yaml
```

1. Copiez les fichiers de ce dossier.
2. Ajustez `values` dans `helmrelease.yaml` (nom du cluster, dépôts à surveiller, mot de passe).
3. Le mot de passe du dashboard : ne le mettez pas en clair dans Git. Créez un secret
   chiffré (SOPS, Sealed Secrets, External Secrets) nommé `argonis-auth` avec la clé
   `password` et gardez `auth.existingSecret: argonis-auth`.
4. `git push`. Flux s'occupe du reste.

Argonis surveille ensuite **votre propre dépôt GitOps** : renseignez `bumpRepos` pour qu'il
repère les nouvelles versions des charts, images, providers Terraform et collections Ansible
qui y sont déclarés, et `argonis bump apply <dépôt> --pr` ouvre la demande de fusion.
