package report

import "strings"

// Composant livré par la distribution Kubernetes (coredns, traefik…), qu'elle réécrit à chaque
// démarrage : il se met à jour en montant la distribution (Deploy.Manager ; Release : le composant).
const (
	ManagerK3s  = "k3s"
	ManagerRKE2 = "rke2"
)

// k3sCharts : charts que k3s installe lui-même, repackagés (version « 34.2.1_up34.2.0 »).
var k3sCharts = map[string]bool{"traefik": true, "traefik-crd": true}

// BundledComponent : la distribution (ManagerK3s, ManagerRKE2) dont le pod est un composant, et
// ce composant, d'après son seul déploiement et son image ("" sinon). Le collecteur reconnaît
// d'abord les preuves que porte la charge de travail (collector/bundled.go) ; ces règles-ci
// servent aussi aux rapports plus anciens, qui ne marquent pas les composants :
//   - les charts que le contrôleur HelmChart installe sont des releases Helm ordinaires, sans lien
//     vers le HelmChart : traefik est reconnu à son chart repackagé par k3s, dans kube-system ;
//     ceux de RKE2 à leur nom (rke2-coredns, rke2-ingress-nginx…) ;
//   - en dernier recours, un manifeste de kube-system dont l'image est celle de la distribution :
//     rancher/mirrored-*, rancher/local-path-provisioner et rancher/klipper-lb pour k3s,
//     rancher/hardened-* et rancher/rke2-* pour RKE2. C'est ce qui les reconnaît sur un agent,
//     dont l'identité ne lit pas les charges de travail (ni donc l'Addon de k3s). Ailleurs que
//     dans kube-system, une image de rancher/ n'est pas un composant (Rancher lui-même, ou une
//     application qui reprend ces images).
func BundledComponent(d *Deploy, image string) (distro, component string) {
	if d == nil || d.Runtime != RuntimeKube {
		return "", ""
	}
	if d.Manager == ManagerK3s || d.Manager == ManagerRKE2 {
		return d.Manager, d.Release
	}
	if d.Namespace != "kube-system" {
		return "", ""
	}
	switch d.Manager {
	case ManagerHelm:
		switch {
		case k3sCharts[d.Chart] && (strings.Contains(d.ChartVersion, "_up") || strings.Contains(d.ChartVersion, "+up")):
			return ManagerK3s, d.Chart
		case strings.HasPrefix(d.Chart, "rke2-"):
			return ManagerRKE2, d.Chart
		}
	case ManagerKubectl, "":
		if m := bundledImage(image); m != "" {
			_, name, _ := strings.Cut(d.Workload, "/")
			return m, name
		}
	}
	return "", ""
}

// bundledImage : la distribution dont l'image vient, d'après son dépôt.
func bundledImage(image string) string {
	repo := image
	if first, rest, ok := strings.Cut(repo, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		repo = rest // registre (docker.io/rancher/…, miroir privé)
	}
	repo, _, _ = strings.Cut(repo, ":")
	switch {
	case strings.HasPrefix(repo, "rancher/mirrored-"), repo == "rancher/local-path-provisioner", repo == "rancher/klipper-lb":
		return ManagerK3s
	case strings.HasPrefix(repo, "rancher/hardened-"), strings.HasPrefix(repo, "rancher/rke2-"):
		return ManagerRKE2
	}
	return ""
}
