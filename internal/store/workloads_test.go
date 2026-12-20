package store

import (
	"context"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Argonis en service sur chaque nœud : chaque nœud rapporte ses réplicas du même Deployment,
// DaemonSet ou StatefulSet. Une seule charge de travail à l'écran et dans les gestes, pas une
// par nœud ; une image construite par vous se reconstruit une fois pour tout le cluster.
func TestReplicasAcrossNodes(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	pod := func(node, name, workload, image string, own bool) Target {
		return Target{
			ID: node + "/container:" + name, Node: node, Kind: KindContainer, Name: name, Image: image,
			Source: "image:" + image, Own: own, Project: "boutique",
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Cluster: "prod", Namespace: "boutique", Workload: workload, Container: "app"},
		}
	}
	for _, img := range []string{"ghcr.io/moi/api:1", "nginx:1.25", "fluent/fluent-bit:3"} {
		must(t, st.ReplacePackages(ctx, "image:"+img, []Pkg{{Ecosystem: "Debian:12", Name: "zlib", Version: "1.2", Location: "var/lib/dpkg/status"}}, ""))
	}
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-Z", Severity: "HIGH", Score: 7.1}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "zlib", "1.2"}, []PkgVuln{{VulnID: "DEBIAN-Z", Fixed: "1.3"}}))
	nodes := []string{"n3", "n1", "n2"}
	for _, n := range nodes {
		must(t, st.SyncTargets(ctx, n, []Target{
			pod(n, "boutique/api", "Deployment/api", "ghcr.io/moi/api:1", true),
			pod(n, "boutique/web", "Deployment/web", "nginx:1.25", false),
			pod(n, "boutique/journaux", "DaemonSet/journaux", "fluent/fluent-bit:3", false),
		}, ""))
	}
	// Une autre image, même nom : un nœud au milieu d'une mise à jour reste à part.
	must(t, st.ReplacePackages(ctx, "image:nginx:1.27", nil, ""))
	must(t, st.SyncTargets(ctx, "n4", []Target{pod("n4", "boutique/web", "Deployment/web", "nginx:1.27", false)}, ""))

	ov, err := st.Overview(ctx)
	must(t, err)
	rows := MergeReplicas(ov.Targets)
	if len(ov.Targets) != 10 || len(rows) != 4 {
		t.Fatalf("%d cibles, %d lignes (4 attendues : api, web 1.25, web 1.27, journaux)", len(ov.Targets), len(rows))
	}
	for _, r := range rows {
		want := []string{"n1", "n2", "n3"}
		if r.Node == "n4" {
			want = nil
		}
		if !slices.Equal(r.Nodes, want) || (want != nil && r.Node != "n1") {
			t.Errorf("%s : nœud %s, nœuds %v", r.ID, r.Node, r.Nodes)
		}
	}

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		for _, tg := range a.Targets {
			if tg.Node == "n4" {
				continue
			}
			if !slices.Equal(tg.Nodes, []string{"n1", "n2", "n3"}) || tg.ID != "n1/"+"container:"+tg.Name {
				t.Errorf("geste %q : cible %+v", a.Title, tg)
			}
		}
		names := map[string]int{}
		for _, tg := range a.Targets {
			names[tg.Name]++
		}
		for n, c := range names {
			if c > 1 && n != "boutique/web" {
				t.Errorf("geste %q : %s cité %d fois", a.Title, n, c)
			}
		}
	}
	rebuilds := 0
	for _, a := range plan.Actions {
		if a.Kind == ActRebuild {
			rebuilds++
		}
	}
	if rebuilds != 1 {
		t.Errorf("une seule reconstruction de l'image maison pour le cluster, %d", rebuilds)
	}

	// Le filtre par cible trouve le geste depuis n'importe quel réplica.
	p2, err := st.Actions(ctx, "", "n2/container:boutique/journaux")
	must(t, err)
	if len(p2.Actions) == 0 {
		t.Fatal("aucun geste pour le réplica de n2")
	}
	ts, err := st.TargetSummary(ctx, "n2/container:boutique/journaux")
	must(t, err)
	if !slices.Equal(ts.Nodes, []string{"n1", "n2", "n3"}) {
		t.Errorf("fiche du réplica : nœuds %v", ts.Nodes)
	}
}
