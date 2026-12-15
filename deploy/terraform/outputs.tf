output "namespace" {
  value = kubernetes_namespace.argonis.metadata[0].name
}

output "dashboard_password" {
  description = "Mot de passe du dashboard (utilisateur « argonis »)."
  value       = random_password.dashboard.result
  sensitive   = true
}
