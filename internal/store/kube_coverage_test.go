package store

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Nœuds sans Argonis : le nœud serveur liste les nœuds du cluster, les agents disent lequel ils
// lisent ; un nœud que personne ne lit est nommé dans la flotte et par un geste d'entretien.
func TestUncoveredNodes(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	machine := func(name, cluster string, k *report.KubeCluster) {
		t.Helper()
		must(t, st.SyncTargets(ctx, name, []Target{{
			ID: name + "/host", Node: name, Kind: KindHost, Name: name, Source: "host:" + name,
			Deploy: &report.Deploy{Cluster: cluster},
		}, {
			ID: name + "/container:web", Node: name, Kind: KindContainer, Name: "web", Image: "nginx:1.25", Source: "image:nginx:1.25",
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: cluster, Namespace: "web", Workload: "Deployment/web", Container: "nginx"},
		}}, ""))
		must(t, st.TouchNode(ctx, name, RolePrimary, "test", time.Hour, ""))
		must(t, st.ReplaceKubeCoverage(ctx, name, k))
	}
	must(t, st.ReplacePackages(ctx, "image:nginx:1.25", nil, ""))
	// prod : le serveur srv1 liste trois nœuds, l'agent ag1 dit le sien, worker-3 n'a rien.
	machine("srv1", "prod", &report.KubeCluster{Cluster: "prod", Node: "srv1", Nodes: []string{"ag1", "srv1", "worker-3"}})
	machine("ag1", "prod", &report.KubeCluster{Cluster: "prod", Node: "ag1"})
	// lab : un secondaire plus ancien (lab2) ne dit pas son nœud, une machine de ce nom le lit.
	machine("lab1", "lab", &report.KubeCluster{Cluster: "lab", Node: "lab1", Nodes: []string{"lab1", "lab2"}})
	machine("lab2", "lab", nil)
	// helm : Argonis lit tout le cluster (chart), pas d'angle mort quoi qu'en dise la liste.
	machine("ops", "helm", &report.KubeCluster{Cluster: "helm", Nodes: []string{"h1", "h2"}})
	machine("h1", "helm", &report.KubeCluster{Cluster: "helm", Node: "h1", Nodes: []string{"h1", "h2"}})

	us, err := st.UncoveredNodes(ctx, WholeFleet)
	must(t, err)
	if len(us) != 1 || us[0].Cluster != "prod" || !slices.Equal(us[0].Missing, []string{"worker-3"}) {
		t.Fatalf("clusters non couverts = %+v", us)
	}
	if got, want := us[0].Summary(), "Cluster prod : 3 nœuds, 2 envoient ; worker-3 n'a pas d'Argonis : ses pods ne sont pas vus."; got != want {
		t.Errorf("résumé = %q, attendu %q", got, want)
	}

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	var cov []Action
	for _, a := range plan.Actions {
		if a.Kind == ActCoverage {
			cov = append(cov, a)
		}
	}
	if len(cov) != 1 {
		t.Fatalf("gestes de couverture = %+v", cov)
	}
	a := cov[0]
	if a.Title != "Installer Argonis sur worker-3, nœud du cluster prod" || a.Project != "prod" || a.Relevant != 0 || a.Fixes != 0 || len(a.Targets) != 0 {
		t.Errorf("geste = %q projet %q relevant %d fixes %d cibles %d", a.Title, a.Project, a.Relevant, a.Fixes, len(a.Targets))
	}
	if !strings.Contains(a.Command, "install.sh | sudo sh -s -- secondaire --token <jeton>") || !strings.Contains(strings.Join(a.Steps, "\n"), "« Ajouter une machine »") {
		t.Errorf("commande %q, étapes %q", a.Command, a.Steps)
	}

	ms, err := st.Machines(ctx, time.Now())
	must(t, err)
	var w *Machine
	for i := range ms {
		if ms[i].Name == "worker-3" {
			w = &ms[i]
		}
	}
	if w == nil || !w.Unwatched || w.Role != MachineUnwatched || !slices.Equal(w.Clusters, []string{"prod"}) || !w.Needs() || w.Known {
		t.Fatalf("worker-3 dans la flotte = %+v", w)
	}

	// L'agent arrive sur worker-3 : plus rien à dire. Révoqué, un rapporteur ne compte plus.
	machine("worker-3", "prod", &report.KubeCluster{Cluster: "prod", Node: "worker-3"})
	if us, _ = st.UncoveredNodes(ctx, WholeFleet); len(us) != 0 {
		t.Errorf("après l'ajout de worker-3 : %+v", us)
	}
	must(t, st.ReplaceKubeCoverage(ctx, "worker-3", nil))
	if us, _ = st.UncoveredNodes(ctx, WholeFleet); len(us) != 0 { // une machine du même nom le lit encore
		t.Errorf("worker-3 enregistrée : %+v", us)
	}
}
