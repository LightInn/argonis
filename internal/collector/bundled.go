package collector

import (
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Composants de la distribution Kubernetes. k3s et RKE2 déploient eux-mêmes coredns, traefik,
// metrics-server ou local-path, et les réécrivent à chaque démarrage : changer leur image ou leur
// release ne tient pas, ils se mettent à jour en montant la distribution. Reconnus sur preuve :
//   - k3s applique les manifestes de /var/lib/rancher/k3s/server/manifests par un objet Addon :
//     la charge de travail porte le label objectset.rio.cattle.io/hash et l'annotation
//     objectset.rio.cattle.io/owner-gvk « k3s.cattle.io/v1, Kind=Addon » ; owner-name est le
//     fichier, dont seuls ceux livrés par k3s sont des composants (un manifeste que vous y
//     déposez se change dans ce fichier, pas en montant k3s) ;
//   - le répartiteur de charge intégré de k3s (servicelb, image rancher/klipper-lb) : un DaemonSet
//     svclb-* par Service LoadBalancer, même les vôtres, au label svccontroller.k3s.cattle.io/svcname ;
//   - sinon les règles de report.BundledComponent (chart repackagé de k3s, charts rke2-*).
//
// L'image seule (rancher/mirrored-*) n'est pas une preuve : RKE1 déploie les mêmes. Le principal
// ne la retient que corroborée dans le cluster (report.BundledImage, store/bundled_actions.go).
//
// Vérifié sur k3s v1.33.1+k3s1 : coredns, local-path-provisioner et metrics-server portent
// l'Addon (sur la charge de travail, pas sur le pod), traefik le chart « _up », svclb-traefik le
// label du répartiteur (sur le pod et le DaemonSet).

// Labels et annotations de la charge de travail que lit le connecteur Kubernetes.
const (
	labelObjectsetHash = "objectset.rio.cattle.io/hash"
	labelServiceLB     = "svccontroller.k3s.cattle.io/svcname"
	annotOwnerGVK      = "objectset.rio.cattle.io/owner-gvk"
	annotOwnerName     = "objectset.rio.cattle.io/owner-name"
)

// k3sAddons : fichiers de manifestes livrés par k3s qui déploient une charge de travail, et son nom.
var k3sAddons = map[string]string{
	"coredns":                   "coredns",
	"local-storage":             "local-path-provisioner",
	"metrics-server-deployment": "metrics-server",
}

// bundled marque d'un composant de la distribution le déploiement d'un pod : Manager k3s ou
// rke2, Release le composant.
func bundled(d *report.Deploy, labels map[string]string) *report.Deploy {
	if d == nil || d.Runtime != report.RuntimeKube {
		return d
	}
	switch name, addon := k3sAddons[labels[annotOwnerName]]; {
	case addon && labels[labelObjectsetHash] != "" &&
		strings.HasPrefix(labels[annotOwnerGVK], "k3s.cattle.io/") && strings.HasSuffix(labels[annotOwnerGVK], "Kind=Addon"):
		d.Manager, d.Release = report.ManagerK3s, name
	case labels[labelServiceLB] != "":
		d.Manager, d.Release = report.ManagerK3s, "servicelb"
	default:
		if distro, comp := report.BundledComponent(d); distro != "" {
			d.Manager, d.Release = distro, comp
		}
	}
	return d
}
