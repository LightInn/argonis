variable "namespace" {
  description = "Espace de noms d'Argonis."
  type        = string
  default     = "argonis"
}

variable "chart_version" {
  description = "Version du chart Helm (voir https://github.com/LightInn/argonis/releases)."
  type        = string
  default     = "0.1.0"
}

variable "cluster_name" {
  description = "Nom du cluster dans le dashboard."
  type        = string
  default     = "k3s"
}

variable "own_images" {
  description = "Motifs des images que vous développez (leurs failles remontent toutes), ex. [\"ghcr.io/moi/*\"]."
  type        = list(string)
  default     = []
}

variable "bump_repos" {
  description = "Dépôts d'infrastructure à surveiller, ex. { gitops = \"https://github.com/moi/gitops.git@main\" }."
  type        = map(string)
  default     = {}
}

variable "github_token" {
  description = "Jeton GitHub (lecture) : notes de version et dépôts privés. Facultatif."
  type        = string
  default     = ""
  sensitive   = true
}

variable "ingress_host" {
  description = "Nom de domaine du dashboard ; vide : pas d'Ingress."
  type        = string
  default     = ""
}

variable "ingress_class" {
  type    = string
  default = ""
}

variable "extra_values" {
  description = "Valeurs Helm supplémentaires (YAML)."
  type        = string
  default     = ""
}
