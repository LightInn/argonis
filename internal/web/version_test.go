package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Issue 39 : les failles d'un Grafana « (devel) » sont masquées, mais pas en silence : la fiche
// de la cible et À faire montrent le geste d'entretien, sans urgence.
func TestUnknownVersionPages(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:grafana", []store.Pkg{{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Location: "usr/share/grafana/bin/grafana"}}, ""))
	must(st.SyncTargets(ctx, "k1", []store.Target{{ID: "k1/container:grafana", Kind: "container", Name: "grafana", Image: "grafana/grafana:main", Source: "image:grafana", State: "running"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-69j6-29vr-p3j9", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2021-39226"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)"}, []store.PkgVuln{{VulnID: "GHSA-69j6-29vr-p3j9", Fixed: "7.5.11"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2021-39226"}}))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	const title = "Grafana : version non déterminée, 1 faille non évaluée dont 1 exploitée ailleurs"
	_, body, _ := get(t, srv.Handler(), "GET", "/targets/k1%2Fcontainer:grafana", nil)
	if !strings.Contains(body, title) || strings.Contains(body, "geste urgent") {
		t.Error("fiche : le geste de la version non déterminée manque, ou est urgent")
	}
	_, body, _ = get(t, srv.Handler(), "GET", "/correctifs", nil)
	if !strings.Contains(body, title) || strings.Contains(body, "(devel) → 7.5.11") {
		t.Error("À faire : le geste manque, ou un geste propose de monter « (devel) »")
	}
}
