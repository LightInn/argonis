package store

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// chartPlan : le chart grafana 14.4.1 tourne sous Flux ; `latest` est ce que la vérification des
// versions a trouvé (vide : jamais vérifié).
func chartPlan(t *testing.T, running, latest string) ActionPlan {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:graf", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	flux := &report.Deploy{
		Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "monitoring", Workload: "Deployment/grafana",
		Container: "grafana", Release: "grafana", Chart: "grafana", ChartVersion: running,
	}
	must(t, st.SyncTargets(ctx, "srv", []Target{{ID: "n/container:grafana", Kind: "container", Name: "grafana", Image: "grafana/grafana:11.0.0", Source: "image:graf", Deploy: flux}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 9.1}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	if latest != "" {
		must(t, st.ReplaceLatestVersions(ctx, "charts", []LatestVersion{{Kind: "helm", Name: "grafana", Current: running, Latest: latest}}))
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	return plan
}

func chartAction(t *testing.T, plan ActionPlan) (Action, bool) {
	t.Helper()
	for _, a := range plan.Actions {
		if a.Kind == ActImage && strings.HasPrefix(a.Title, "Mettre à jour le chart") {
			return a, true
		}
	}
	return Action{}, false
}

// Le chart qui tourne est la dernière version de son dépôt : plus de geste, ses failles attendent l'éditeur.
func TestChartOnLatestLeavesTheList(t *testing.T) {
	plan := chartPlan(t, "14.4.1", "14.4.1")
	if a, ok := chartAction(t, plan); ok {
		t.Fatalf("le chart est à jour, aucune action attendue : %+v", a)
	}
	if plan.Fixable != 0 || plan.Waiting != 1 || plan.Urgent != 0 {
		t.Errorf("fixable=%d waiting=%d urgent=%d", plan.Fixable, plan.Waiting, plan.Urgent)
	}
}

func TestChartWithNewerVersionIsAnAction(t *testing.T) {
	a, ok := chartAction(t, chartPlan(t, "14.4.1", "15.0.0"))
	if !ok || a.To != "15.0.0" || a.OnLatest || a.VersionCheck != CheckNewer {
		t.Fatalf("%+v", a)
	}
}

// Sans version connue (jamais vérifié) ou avec une « dernière version » plus ancienne que celle qui
// tourne, on ne conclut rien et on le dit.
func TestChartUnknownLatestSaysSo(t *testing.T) {
	for name, latest := range map[string]string{"jamais vérifié": "", "vérification périmée": "14.3.0"} {
		a, ok := chartAction(t, chartPlan(t, "14.4.1", latest))
		if !ok {
			t.Fatalf("%s : le geste doit rester proposé", name)
		}
		s := joined(a)
		if a.To != "" || a.OnLatest || a.VersionCheck != CheckUnknown ||
			!strings.Contains(s, "Argonis n'a pas pu vérifier si une version plus récente existe") || strings.Contains(s, "Monter le chart") {
			t.Errorf("%s : to=%q check=%q étapes : %s", name, a.To, a.VersionCheck, s)
		}
	}
}

// Une image sans balayage de dépôt mais vérifiée à jour auprès de son registre passe en attente.
func TestImageVerifiedUpToDateWithoutBump(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:x", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(t, st.SyncTargets(ctx, "srv", []Target{
		{ID: "n/container:x", Kind: "container", Name: "x", Image: "excalidraw/excalidraw:latest", Source: "image:x"},
		{ID: "n/container:y", Kind: "container", Name: "y", Image: "docker.io/library/zk:3.9.1", Source: "image:x"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.ReplaceLatestVersions(ctx, "conteneurs", []LatestVersion{{Kind: "image", Name: "zk", Current: "3.9.1", Latest: "3.9.1"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if strings.Contains(a.ID, "zk") {
			t.Errorf("zk est à jour : %+v", a)
		}
		if strings.Contains(a.ID, "excalidraw") && a.VersionCheck != CheckUnknown {
			t.Errorf("tag flottant sans version connue : %+v", a)
		}
	}
}
