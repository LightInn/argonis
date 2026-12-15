# Argonis avec Terraform

Module qui installe le chart Helm d'Argonis dans un cluster Kubernetes (k3s). Il crée
l'espace de noms, un mot de passe pour le dashboard et la release Helm.

```hcl
module "argonis" {
  source       = "github.com/LightInn/argonis//deploy/terraform"
  cluster_name = "prod"
  own_images   = ["ghcr.io/moi/*"]
  bump_repos   = { gitops = "https://github.com/moi/gitops.git@main" }
  ingress_host = "argonis.example.org"
}
```

Avec Flux, préférez `deploy/flux/` : Flux suit alors tout seul les nouvelles versions du chart.
Avec Terraform, ces mises à jour passent par `var.chart_version` — que `argonis bump`
(ou Renovate) sait repérer dans vos fichiers `.tf` et proposer par demande de fusion.
