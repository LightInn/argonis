package store

import (
	"context"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Deux clusters avec le même espace de noms : leurs projets et leurs gestes ne se mélangent
// pas. Avec un seul cluster, rien ne change.
func TestClustersKeepProjectsApart(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	pod := func(node, cluster string) Target {
		return Target{
			ID: node + "/container:boutique/api", Kind: KindContainer, Name: "boutique/api", Image: "ghcr.io/moi/api:1",
			Source: "image:api", Own: true, Project: "boutique",
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: cluster, Namespace: "boutique", Workload: "Deployment/api"},
		}
	}
	must(t, st.ReplacePackages(ctx, "image:api", []Pkg{{Ecosystem: "Debian:12", Name: "zlib", Version: "1.2", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-Z", Severity: "HIGH", Score: 7.1}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "zlib", "1.2"}, []PkgVuln{{VulnID: "DEBIAN-Z", Fixed: "1.3"}}))

	projects := func() []string {
		t.Helper()
		ov, err := st.Overview(ctx)
		must(t, err)
		var out []string
		for _, tg := range ov.Targets {
			out = append(out, tg.Project)
		}
		slices.Sort(out)
		return out
	}
	must(t, st.SyncTargets(ctx, "n1", []Target{pod("n1", "prod")}, ""))
	if got := projects(); !slices.Equal(got, []string{"boutique"}) {
		t.Fatalf("un seul cluster : projets %v", got)
	}

	must(t, st.SyncTargets(ctx, "n2", []Target{pod("n2", "lab")}, ""))
	if got := projects(); !slices.Equal(got, []string{"boutique (lab)", "boutique (prod)"}) {
		t.Fatalf("deux clusters : projets %v", got)
	}
	plan, err := st.Actions(ctx, "boutique (prod)", "")
	must(t, err)
	if len(plan.Actions) != 1 || len(plan.Actions[0].Targets) != 1 || plan.Actions[0].Targets[0].Cluster != "prod" {
		t.Fatalf("gestes du projet boutique (prod) : %+v", plan.Actions)
	}
	ts, err := st.TargetSummary(ctx, "n2/container:boutique/api")
	must(t, err)
	if ts.Project != "boutique (lab)" || ClusterOf(ts.Deploy) != "lab" {
		t.Fatalf("cible : %q %q", ts.Project, ClusterOf(ts.Deploy))
	}

	// Une cible absente (chargée seule) suit la même règle.
	must(t, st.SyncTargets(ctx, "n2", nil, ""))
	must(t, st.SyncTargets(ctx, "n3", []Target{pod("n3", "dev")}, ""))
	ts, err = st.TargetSummary(ctx, "n2/container:boutique/api")
	must(t, err)
	if ts.Project != "boutique (lab)" {
		t.Fatalf("cible absente : %q", ts.Project)
	}
}

// Un cluster qui n'a que son empreinte prend le nom de sa première machine connue, sinon de celle
// qui rapporte ses pods ; un nom choisi reste tel quel. Le projet garde son identifiant.
func TestClusterNames(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	pod := func(node, cluster string) Target {
		return Target{ID: node + "/container:p", Kind: KindContainer, Name: "p", Project: "boutique", Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: cluster}}
	}
	must(t, st.SyncTargets(ctx, "srv-b", []Target{
		pod("srv-b", "k8s-1a2b3c4d"),
		{ID: "srv-b/host", Kind: KindHost, Name: "srv-b", Deploy: &report.Deploy{Manager: report.ManagerK3s, Cluster: "k8s-1a2b3c4d"}},
	}, ""))
	must(t, st.SyncTargets(ctx, "a-chart", []Target{pod("a-chart", "k8s-1a2b3c4d")}, ""))
	must(t, st.SyncTargets(ctx, "x", []Target{pod("x", "k8s-99999999")}, ""))
	must(t, st.SyncTargets(ctx, "y", []Target{pod("y", "prod")}, ""))
	ov, err := st.Overview(ctx)
	must(t, err)
	got := map[string]string{}
	for _, tg := range ov.Targets {
		got[tg.ID] = tg.ClusterName
		if tg.ID == "a-chart/container:p" && tg.Project != "boutique (k8s-1a2b3c4d)" {
			t.Errorf("projet : %q", tg.Project)
		}
	}
	for id, want := range map[string]string{
		"srv-b/host": "cluster de srv-b", "srv-b/container:p": "cluster de srv-b", "a-chart/container:p": "cluster de srv-b",
		"x/container:p": "cluster de x", "y/container:p": "",
	} {
		if got[id] != want {
			t.Errorf("%s : %q, attendu %q", id, got[id], want)
		}
	}
}
