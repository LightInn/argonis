package collector

import "strings"

// Projets : regrouper les conteneurs d'une même application, quel que soit le moteur.
// Coolify est rattaché à part (par son API, dans ingest) ; ici ce sont les labels posés
// par docker compose et par les outils de Kubernetes.

// Labels lus, du plus précis au plus général. Le premier présent donne le projet.
var projectLabels = []string{
	"app.kubernetes.io/part-of",        // convention Kubernetes : l'application dont c'est une pièce
	"argocd.argoproj.io/instance",      // application Argo CD
	"helm.toolkit.fluxcd.io/name",      // HelmRelease de Flux
	"kustomize.toolkit.fluxcd.io/name", // Kustomization de Flux
	"app.kubernetes.io/instance",       // release Helm
	"release",                          // anciens charts Helm
	"com.docker.compose.project",       // docker compose
}

// NamespaceLabel porte l'espace de noms d'un pod (posé par le connecteur Kubernetes).
const NamespaceLabel = "io.kubernetes.pod.namespace"

// Espaces de noms de la plateforme : leurs pods sont rangés avec la plateforme.
var platformNamespaces = map[string]bool{
	"kube-system": true, "kube-public": true, "kube-node-lease": true, "flux-system": true, "argocd": true,
	"cert-manager": true, "ingress-nginx": true, "traefik": true, "metallb-system": true, "longhorn-system": true,
	"calico-system": true, "tigera-operator": true, "cattle-system": true, "monitoring": true, "argonis": true,
}

// ProjectOf déduit le projet d'un conteneur de ses labels, et s'il appartient à la plateforme.
func ProjectOf(labels map[string]string) (project string, platform bool) {
	ns := labels[NamespaceLabel]
	if platformNamespaces[ns] {
		return "Plateforme Kubernetes", true
	}
	for _, k := range projectLabels {
		if v := strings.TrimSpace(labels[k]); v != "" {
			return v, false
		}
	}
	if ns != "" && ns != "default" {
		return ns, false
	}
	return "", false
}
