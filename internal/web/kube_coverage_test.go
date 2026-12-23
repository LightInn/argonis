package web

import (
	"context"
	"html"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un nœud de cluster sans Argonis : la vue de flotte le nomme, avec la commande d'ajout, et le
// geste d'entretien le dit.
func TestUncoveredNodeOnScreen(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"srv1", "ag1"} {
		must(st.SyncTargets(ctx, n, []store.Target{{
			ID: n + "/container:web", Node: n, Kind: store.KindContainer, Name: "web", Image: "nginx:1.25", Source: "image:nginx:1.25",
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: "prod", Namespace: "web", Workload: "Deployment/web", Container: "nginx"},
		}}, ""))
		must(st.TouchNode(ctx, n, store.RolePrimary, "test", time.Hour, ""))
	}
	must(st.ReplacePackages(ctx, "image:nginx:1.25", nil, ""))
	must(st.ReplaceKubeCoverage(ctx, "srv1", &report.KubeCluster{Cluster: "prod", Node: "srv1", Nodes: []string{"ag1", "srv1", "worker-3"}}))
	must(st.ReplaceKubeCoverage(ctx, "ag1", &report.KubeCluster{Cluster: "prod", Node: "ag1"}))

	s, _ := New(st, "", "test")
	h := s.Handler()
	_, body, _ := get(t, h, "GET", "/projets?vue=groupes", nil)
	body = html.UnescapeString(body)
	for _, want := range []string{
		"Cluster prod : 3 nœuds, 2 envoient ; worker-3 n'a pas d'Argonis : ses pods ne sont pas vus.",
		"sudo sh -s -- secondaire --token <jeton>",
		"nœud sans Argonis · nœud prod",
		`<a href="/parametres?tab=cluster">pas d'Argonis, ses pods ne sont pas vus</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Projets sans %q", want)
		}
	}
	if _, body, _ := get(t, h, "GET", "/correctifs", nil); !strings.Contains(body, "Installer Argonis sur worker-3, nœud du cluster prod") {
		t.Errorf("Correctifs sans le geste d'entretien")
	}
}
