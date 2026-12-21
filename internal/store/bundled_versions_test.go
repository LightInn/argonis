package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Le chart seul lit le cluster : aucun nœud n'envoie son k3s, mais la liste des nœuds qu'il lit
// donne la version de leur kubelet. Le geste de k3s la dit, la plus ancienne, et vise le canal de
// sa branche. Une version d'une autre distribution sous le même nom de cluster ne compte pas.
func TestBundledVersionFromNodes(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	src := "image:rancher/mirrored-coredns-coredns:1.12.1"
	must(t, st.ReplacePackages(ctx, src, []Pkg{{Ecosystem: "Go", Name: "golang.org/x/net", Version: "0.36.0", Location: "coredns"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GO-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Go", "golang.org/x/net", "0.36.0"}, []PkgVuln{{VulnID: "GO-1", Fixed: "0.38.0"}}))
	d := &report.Deploy{Runtime: report.RuntimeKube, Container: "c", Cluster: "prod", Manager: report.ManagerK3s, Release: "coredns", Namespace: "kube-system", Workload: "Deployment/coredns"}
	must(t, st.SyncTargets(ctx, "prod", []Target{{ID: "prod/container:kube-system/coredns", Node: "prod", Kind: KindContainer, Name: "kube-system/coredns", Image: "rancher/mirrored-coredns-coredns:1.12.1", Source: src, Deploy: d}}, ""))
	must(t, st.TouchNode(ctx, "prod", RolePrimary, "test", time.Hour, ""))

	title := func() Action {
		t.Helper()
		plan, err := st.Actions(ctx, "", "")
		must(t, err)
		for _, a := range plan.Actions {
			if strings.Contains(a.Title, "coredns") {
				return a
			}
		}
		t.Fatalf("pas de geste de k3s : %+v", plan.Actions)
		return Action{}
	}
	if a := title(); a.Title != "Monter k3s du cluster prod : corrige coredns (1 faille)" || !strings.Contains(strings.Join(a.Steps, " "), "ne connaît pas la version") {
		t.Fatalf("sans liste des nœuds : %q %v", a.Title, a.Steps)
	}

	cov := &report.KubeCluster{
		Cluster: "prod", Nodes: []string{"prod-srv", "prod-agent", "autre"},
		Versions: map[string]string{"prod-srv": "v1.35.0+k3s1", "prod-agent": "v1.34.6+k3s1", "autre": "v1.33.0+rke2r1"},
	}
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	a := title()
	if a.Title != "Monter k3s 1.34.6+k3s1 du cluster prod (2 nœuds) : corrige coredns (1 faille)" {
		t.Errorf("titre : %q", a.Title)
	}
	steps := strings.Join(a.Steps, " | ")
	for _, w := range []string{
		"k3s sur les nœuds du cluster prod : prod-agent (v1.34.6+k3s1), prod-srv (v1.35.0+k3s1) ; version la plus ancienne : v1.34.6+k3s1",
		"INSTALL_K3S_CHANNEL=v1.34",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("étapes sans %q : %s", w, steps)
		}
	}
	if strings.Contains(steps, "ne connaît pas la version") || strings.Contains(steps, "rke2") {
		t.Errorf("étapes : %s", steps)
	}
}
