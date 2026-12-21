package collector

import (
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Les métadonnées sont celles d'un vrai k3s v1.33.1+k3s1 (essai du 21 décembre 2026), que le
// connecteur Kubernetes reprend de la charge de travail.
func TestBundled(t *testing.T) {
	addon := func(file string) map[string]string {
		return map[string]string{
			NamespaceLabel: "kube-system", "objectset.rio.cattle.io/hash": "bce283298811743a0386ab510f2f67ef74240c57",
			"objectset.rio.cattle.io/owner-gvk": "k3s.cattle.io/v1, Kind=Addon", "objectset.rio.cattle.io/owner-name": file,
		}
	}
	helm := func(ns, chart, release string) map[string]string {
		return map[string]string{
			NamespaceLabel: ns, "app.kubernetes.io/managed-by": "Helm", "helm.sh/chart": chart,
			"app.kubernetes.io/instance": release + "-" + ns, "meta.helm.sh/release-name": release,
		}
	}
	for _, c := range []struct {
		name, image  string
		labels       map[string]string
		manager, rel string
	}{
		{"coredns", "rancher/mirrored-coredns-coredns:1.12.1", addon("coredns"), report.ManagerK3s, "coredns"},
		{"local-path (image hors mirrored)", "rancher/local-path-provisioner:v0.0.31", addon("local-storage"), report.ManagerK3s, "local-path-provisioner"},
		{"metrics-server", "rancher/mirrored-metrics-server:v0.7.2", addon("metrics-server-deployment"), report.ManagerK3s, "metrics-server"},
		// Un manifeste déposé à côté de ceux de k3s : à vous, il se change dans son fichier.
		{"manifeste déposé", "nginx:1.27", addon("monapp"), report.ManagerKubectl, ""},
		{"Addon sans hash", "nginx:1.27", map[string]string{NamespaceLabel: "kube-system", "objectset.rio.cattle.io/owner-gvk": "k3s.cattle.io/v1, Kind=Addon", "objectset.rio.cattle.io/owner-name": "coredns"}, report.ManagerKubectl, ""},
		{"répartiteur servicelb", "rancher/klipper-lb:v0.4.13", map[string]string{NamespaceLabel: "kube-system", "svccontroller.k3s.cattle.io/svcname": "traefik"}, report.ManagerK3s, "servicelb"},
		{"traefik de k3s", "rancher/mirrored-library-traefik:3.3.6", helm("kube-system", "traefik-34.2.1_up34.2.0", "traefik"), report.ManagerK3s, "traefik"},
		{"traefik à vous", "traefik:v3.3.6", helm("kube-system", "traefik-34.2.0", "traefik"), report.ManagerHelm, "traefik"},
		{"traefik de k3s hors kube-system", "rancher/mirrored-library-traefik:3.3.6", helm("web", "traefik-34.2.1_up34.2.0", "traefik"), report.ManagerHelm, "traefik"},
		{"chart de RKE2", "rancher/hardened-coredns:v1.12.0", helm("kube-system", "rke2-coredns-1.39.201", "rke2-coredns"), report.ManagerRKE2, "rke2-coredns"},
		// L'image seule n'est qu'un indice (RKE1 déploie les mêmes) : le principal la corrobore.
		{"image de k3s seule", "docker.io/rancher/mirrored-pause:3.6", map[string]string{NamespaceLabel: "kube-system", "argonis.io/workload": "DaemonSet/pause"}, report.ManagerKubectl, ""},
		{"image de RKE2 seule", "registry.local:5000/rancher/hardened-kubernetes:v1.33.1", map[string]string{NamespaceLabel: "kube-system", "argonis.io/workload": "DaemonSet/proxy"}, report.ManagerKubectl, ""},
		{"image de rancher ailleurs", "rancher/mirrored-pause:3.6", map[string]string{NamespaceLabel: "outils", "argonis.io/workload": "Deployment/pause"}, report.ManagerKubectl, ""},
	} {
		d := bundled(DeployOf(c.labels), c.labels)
		if d.Manager != c.manager || d.Release != c.rel {
			t.Errorf("%s : %q %q, attendu %q %q", c.name, d.Manager, d.Release, c.manager, c.rel)
		}
	}
	// L'indice de l'image : dans kube-system, d'un manifeste, et seulement là.
	for _, c := range []struct {
		image, ns, distro, comp string
	}{
		{"docker.io/rancher/mirrored-pause:3.6", "kube-system", report.ManagerK3s, "pause"},
		{"registry.local:5000/rancher/hardened-kubernetes:v1.33.1", "kube-system", report.ManagerRKE2, "pause"},
		{"rancher/mirrored-pause:3.6", "outils", "", ""},
		{"nginx:1.27", "kube-system", "", ""},
	} {
		d := DeployOf(map[string]string{NamespaceLabel: c.ns, "argonis.io/workload": "DaemonSet/pause"})
		if distro, comp := report.BundledImage(d, c.image); distro != c.distro || comp != c.comp {
			t.Errorf("image %s dans %s : %q %q, attendu %q %q", c.image, c.ns, distro, comp, c.distro, c.comp)
		}
	}
	// Hors Kubernetes, rien ne change.
	if d := bundled(DeployOf(map[string]string{"com.docker.compose.project": "x"}), nil); d.Manager != report.ManagerCompose {
		t.Errorf("docker : %+v", d)
	}
}

// Le nom de la release vient de l'annotation de Helm, pas du label d'instance (que le chart
// traefik écrit « traefik-kube-system »).
func TestDeployOfHelmReleaseName(t *testing.T) {
	d := DeployOf(map[string]string{NamespaceLabel: "web", "app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": "traefik-web", "meta.helm.sh/release-name": "traefik"})
	if d.Release != "traefik" {
		t.Errorf("release : %q", d.Release)
	}
	if d := DeployOf(map[string]string{NamespaceLabel: "web", "app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": "pg"}); d.Release != "pg" {
		t.Errorf("sans annotation : %q", d.Release)
	}
}

// Les imagePullSecrets du pod (label posé par le connecteur) passent dans son déploiement.
func TestDeployOfPullSecrets(t *testing.T) {
	d := DeployOf(map[string]string{NamespaceLabel: "boutique", "argonis.io/pull-secrets": "regcred,ghcr-lecture"})
	if d.PullSecrets != "regcred,ghcr-lecture" {
		t.Errorf("secrets : %+v", d.PullSecrets)
	}
	if d := DeployOf(map[string]string{NamespaceLabel: "boutique"}); d.PullSecrets != "" {
		t.Errorf("sans secret : %+v", d.PullSecrets)
	}
}
