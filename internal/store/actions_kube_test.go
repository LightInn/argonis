package store

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// La commande kubectl est protégée (les noms viennent d'un secondaire qui peut mentir), et un
// CronJob ne se redémarre pas : un tag flottant se retélécharge à sa prochaine exécution.
func TestKubectlImageCmd(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeKube, Namespace: "prod; rm -rf /", Workload: "Deployment/web", Container: "app"}
	if got := kubectlImageCmd(d, "nginx", "1.27", "1.25"); got != `kubectl -n 'prod; rm -rf /' set image deployment/web app=nginx:1.27` {
		t.Errorf("commande : %s", got)
	}
	if got := kubectlImageCmd(d, "nginx", "", "latest"); got != `kubectl -n 'prod; rm -rf /' rollout restart deployment/web` {
		t.Errorf("redémarrage : %s", got)
	}
	cj := &report.Deploy{Runtime: report.RuntimeKube, Namespace: "prod", Workload: "CronJob/sauvegarde", Container: "app"}
	if got := kubectlImageCmd(cj, "restic", "", "latest"); got != "" {
		t.Errorf("CronJob : pas de redémarrage, %q", got)
	}
	if got := kubectlImageCmd(cj, "restic", "0.18", "0.17"); got != "kubectl -n prod set image cronjob/sauvegarde app=restic:0.18" {
		t.Errorf("CronJob, nouveau tag : %s", got)
	}
}

// Une image fixée dans les values d'une release Helm : le chart et sa version viennent du
// label helm.sh/chart, seule la valeur de l'image change.
func TestHelmImageStep(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Release: "boutique", Namespace: "prod", Chart: "web", ChartVersion: "1.4.0"}
	step, cmd := helmSteps(&Action{}, d, false, "1.27")
	if cmd != "helm upgrade boutique <dépôt>/web -n prod --reuse-values --version 1.4.0 --set image.tag=1.27" {
		t.Errorf("commande : %s", cmd)
	}
	if !strings.Contains(step, "release Helm boutique (chart web 1.4.0)") || !strings.Contains(step, "helm get values boutique -n prod") {
		t.Errorf("étape : %s", step)
	}
}

// La même image dans une HelmRelease et dans un manifeste appliqué à la main : le geste dit les
// deux objets à changer, chacun avec son « Où » et sa commande, plutôt que l'image seule.
func TestImageActionPlaces(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:nginx:1.25", []Pkg{{Ecosystem: "Debian:12", Name: "zlib", Version: "1.2", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-Z", Severity: "HIGH", Score: 7.1}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "zlib", "1.2"}, []PkgVuln{{VulnID: "DEBIAN-Z", Fixed: "1.3"}}))
	pod := func(node, name string, d report.Deploy) Target {
		d.Runtime, d.Cluster, d.Container = report.RuntimeKube, "prod", "nginx"
		return Target{ID: node + "/container:" + name, Node: node, Kind: KindContainer, Name: name, Image: "nginx:1.25", Source: "image:nginx:1.25", Deploy: &d}
	}
	web := pod("n1", "boutique/web", report.Deploy{Manager: report.ManagerFluxHelm, Release: "web", Namespace: "boutique", Workload: "Deployment/web"})
	front := report.Deploy{Manager: report.ManagerKubectl, Namespace: "blog", Workload: "Deployment/front"}
	must(t, st.SyncTargets(ctx, "n1", []Target{web, pod("n1", "blog/front", front)}, ""))
	must(t, st.SyncTargets(ctx, "n2", []Target{pod("n2", "blog/front", front)}, ""))

	image := func() Action {
		t.Helper()
		plan, err := st.Actions(ctx, "", "")
		must(t, err)
		for _, a := range plan.Actions {
			if a.Kind == ActImage {
				return a
			}
		}
		t.Fatalf("pas de geste d'image : %+v", plan.Actions)
		return Action{}
	}
	a := image()
	if a.Title != "Mettre à jour l'image nginx dans 2 objets Kubernetes" || a.Command != "" || len(a.Places) != 2 {
		t.Fatalf("geste : %q %q %+v", a.Title, a.Command, a.Places)
	}
	if p := a.Places[0]; p.Label != "le manifeste de Deployment/front (blog)" || !slices.Equal(p.Nodes, []string{"n1", "n2"}) {
		t.Errorf("manifeste : %+v", p)
	}
	if p := a.Places[1]; p.Label != "la HelmRelease boutique/web" || p.Manager != report.ManagerFluxHelm || !slices.Equal(p.Nodes, []string{"n1"}) {
		t.Errorf("HelmRelease : %+v", p)
	}
	steps := strings.Join(a.Steps, " | ")
	for _, w := range []string{
		"Cette image tourne dans 2 objets Kubernetes : changer chacun.",
		"Où : Deployment/front, conteneur nginx, espace de noms blog, cluster prod (réplicas sur 2 nœuds : n1, n2).",
		"Commande pour le manifeste de Deployment/front (blog) : kubectl -n blog set image deployment/front nginx=nginx:<nouveau tag>",
		"Où : Deployment/web, conteneur nginx, espace de noms boutique, cluster prod.",
		"Monter la version dans la HelmRelease web du dépôt GitOps",
		"Commande pour la HelmRelease boutique/web : flux reconcile helmrelease web -n boutique --with-source",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("étapes sans %q :\n%s", w, steps)
		}
	}

	// Un seul objet : le titre le nomme, la commande redevient celle du geste.
	must(t, st.SyncTargets(ctx, "n1", []Target{web}, ""))
	must(t, st.SyncTargets(ctx, "n2", nil, ""))
	a = image()
	if a.Title != "Mettre à jour l'image nginx dans la HelmRelease boutique/web" || a.Command != "flux reconcile helmrelease web -n boutique --with-source" {
		t.Errorf("un objet : %q %q", a.Title, a.Command)
	}
}

// Une release posée par un objet HelmChart de k3s : un helm upgrade serait défait par le
// contrôleur. Le geste dit de changer l'objet, et sa commande ne fait que le montrer et l'ouvrir.
func TestHelmChartObjectStep(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Release: "argonis", Namespace: "argonis", Chart: "argonis", ChartVersion: "0.17.0", HelmChart: "kube-system/argonis"}
	for _, chart := range []bool{true, false} {
		step, cmd := helmSteps(&Action{To: "0.18.0"}, d, chart, "1.27")
		if cmd != "kubectl -n kube-system get helmchart argonis -o yaml\nkubectl -n kube-system edit helmchart argonis" || strings.Contains(cmd, "helm upgrade") {
			t.Errorf("commande : %s", cmd)
		}
		if !strings.Contains(step, "objet HelmChart kube-system/argonis") || !strings.Contains(step, "/var/lib/rancher/k3s/server/manifests") {
			t.Errorf("étape : %s", step)
		}
		if chart != strings.Contains(step, "spec.version (0.18.0)") {
			t.Errorf("chart %v : %s", chart, step)
		}
	}
}
