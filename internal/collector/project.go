package collector

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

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

// DeployOf déduit des labels d'un conteneur comment il est déployé : c'est ce qui dit où
// et comment le mettre à jour (Coolify, docker compose, Helm, Flux, Argo CD, kubectl…).
func DeployOf(labels map[string]string) *report.Deploy {
	get := func(k string) string { return strings.TrimSpace(labels[k]) }
	if ns, ok := labels[NamespaceLabel]; ok {
		d := &report.Deploy{Runtime: report.RuntimeKube, Cluster: get("argonis.io/cluster"), Namespace: ns, Workload: get("argonis.io/workload"), Container: get("argonis.io/container")}
		d.PullSecrets, d.HelmChart = get("argonis.io/pull-secrets"), get("argonis.io/helmchart")
		d.Owner = get("argonis.io/owner")
		chart := get("helm.sh/chart")
		if chart == "" {
			chart = get("chart")
		}
		if chart != "" {
			d.Chart, d.ChartVersion = splitChart(chart)
		}
		helm := strings.EqualFold(get("app.kubernetes.io/managed-by"), "Helm") || strings.EqualFold(get("heritage"), "Helm") || chart != ""
		switch {
		case get("helm.toolkit.fluxcd.io/name") != "":
			d.Manager, d.Release = report.ManagerFluxHelm, get("helm.toolkit.fluxcd.io/name")
		case get("argocd.argoproj.io/instance") != "":
			d.Manager, d.Release = report.ManagerArgoCD, get("argocd.argoproj.io/instance")
		case get("kustomize.toolkit.fluxcd.io/name") != "":
			d.Manager, d.Release = report.ManagerFluxKust, get("kustomize.toolkit.fluxcd.io/name")
		case helm:
			d.Manager = report.ManagerHelm
			// Le nom de la release, que Helm annote sur la charge de travail ; à défaut, le label
			// d'instance, qui ne lui est égal que par convention.
			d.Release = cmp.Or(get("meta.helm.sh/release-name"), get("app.kubernetes.io/instance"), get("release"))
		default:
			d.Manager = report.ManagerKubectl
		}
		return d
	}
	d := &report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerDocker}
	switch {
	case get("coolify.applicationId") != "" || get("coolify.serviceId") != "":
		d.Manager = report.ManagerCoolify
	case get("com.docker.compose.project") != "":
		d.Manager = report.ManagerCompose
	}
	d.ComposeProject, d.ComposeDir, d.Service = get("com.docker.compose.project"), get("com.docker.compose.project.working_dir"), get("com.docker.compose.service")
	if d.Manager == report.ManagerCompose {
		d.ComposeVersion = get("com.docker.compose.version")
	}
	return d
}

// splitChart : « postgresql-12.1.2 » → « postgresql », « 12.1.2 ». Le label helm.sh/chart
// colle le nom et la version ; la version commence au premier tiret suivi de « 1.2 ».
func splitChart(s string) (name, version string) {
	if m := chartRe.FindStringSubmatch(s); m != nil {
		return m[1], m[2]
	}
	return s, ""
}

var chartRe = regexp.MustCompile(`^(.+?)-(v?\d+\.\d+.*)$`)

// Registres publics : une image qui en vient est a priori celle d'un éditeur.
var publicRegistries = []string{
	"docker.io", "index.docker.io", "registry-1.docker.io", "ghcr.io", "quay.io", "gcr.io", "registry.k8s.io",
	"k8s.gcr.io", "public.ecr.aws", "mcr.microsoft.com", "lscr.io", "docker.elastic.co", "registry.gitlab.com", "cgr.dev", "nvcr.io",
	"docker.n8n.io", "codeberg.org", "registry.opensource.zalan.do", "registry.suse.com", "registry.access.redhat.com", "registry.redhat.io",
}

// Premiers segments d'un cache ou miroir (projet « proxy cache » de Harbor, Nexus…) :
// les images qu'ils servent viennent d'un registre public.
var mirrorPaths = map[string]bool{
	"dockerhub": true, "docker-hub": true, "docker.io": true, "hub": true, "proxy": true, "cache": true,
	"mirror": true, "mirrors": true, "ghcr": true, "ghcr.io": true, "quay": true, "quay.io": true, "gcr": true, "k8s": true,
	"registry.k8s.io": true, "library": true, "dockerhub-proxy": true, "docker-proxy": true, "public": true,
}

// PrivateImage : l'image vient d'un registre privé (Harbor, registre local…) et pas d'un
// cache de registre public. Celles-là sont presque toujours construites par vous.
func PrivateImage(ref string) bool {
	host, rest, ok := strings.Cut(ref, "/")
	if !ok || (!strings.ContainsAny(host, ".:") && host != "localhost") {
		return false // image Docker Hub (« nginx », « bitnami/redis ») ou locale
	}
	host = strings.ToLower(host)
	for _, p := range publicRegistries {
		if host == p || strings.HasSuffix(host, "."+p) {
			return false
		}
	}
	first, _, _ := strings.Cut(strings.ToLower(rest), "/")
	return !mirrorPaths[first] && !strings.HasSuffix(first, "-proxy") && !strings.HasSuffix(first, "-cache") && !strings.HasSuffix(first, "-mirror")
}
