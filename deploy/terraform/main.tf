# Déploie Argonis dans un cluster Kubernetes (k3s) avec le chart Helm du dépôt.
#
#   module "argonis" {
#     source        = "github.com/LightInn/argonis//deploy/terraform"
#     cluster_name  = "prod"
#     own_images    = ["ghcr.io/moi/*"]
#     ingress_host  = "argonis.example.org"
#   }

resource "kubernetes_namespace" "argonis" {
  metadata {
    name = var.namespace
    labels = {
      "pod-security.kubernetes.io/enforce" = "restricted"
    }
  }
}

# Mot de passe du dashboard, généré et gardé dans l'état Terraform (chiffrez-le).
resource "random_password" "dashboard" {
  length  = 32
  special = false
}

resource "kubernetes_secret" "auth" {
  metadata {
    name      = "argonis-auth"
    namespace = kubernetes_namespace.argonis.metadata[0].name
  }
  data = {
    password = random_password.dashboard.result
  }
}

resource "helm_release" "argonis" {
  name       = "argonis"
  namespace  = kubernetes_namespace.argonis.metadata[0].name
  repository = "oci://ghcr.io/lightinn/charts"
  chart      = "argonis"
  version    = var.chart_version

  values = compact([
    yamlencode({
      clusterName = var.cluster_name
      auth        = { existingSecret = kubernetes_secret.auth.metadata[0].name }
      ownImages   = join(",", var.own_images)
      bumpRepos   = join(",", [for k, v in var.bump_repos : "${k}=${v}"])
      ingress = {
        enabled   = var.ingress_host != ""
        host      = var.ingress_host
        className = var.ingress_class
      }
    }),
    var.extra_values,
  ])

  dynamic "set_sensitive" {
    for_each = nonsensitive(var.github_token != "") ? { token = true } : {}
    content {
      name  = "github.token"
      value = var.github_token
    }
  }
}
