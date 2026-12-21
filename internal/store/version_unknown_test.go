package store

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
)

// Issue 39 : le module principal de Grafana sans version (« (devel) ») ; CVE-2021-39226,
// exploitée (KEV) et corrigée en 7.5.11, sortait urgente à 79. Le constat reste, masqué avec sa
// raison, jamais urgent, et aucun geste ne la compte urgente.
func TestUnknownVersionNeverUrgent(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:grafana", []Pkg{
		{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Location: "usr/share/grafana/bin/grafana"},
	}, ""))
	must(t, st.SyncTargets(ctx, "k1", []Target{
		{ID: "k1/pod:monitoring/grafana", Kind: "container", Name: "grafana", Image: "grafana/grafana", Source: "image:grafana", Own: true, Built: true, PublicPorts: []string{"3000/tcp"}},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GHSA-69j6-29vr-p3j9", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2021-39226"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Go", "github.com/grafana/grafana", "(devel)"}, []PkgVuln{{VulnID: "GHSA-69j6-29vr-p3j9", Fixed: "7.5.11"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2021-39226"}}))
	fs, err := st.Findings(ctx, FindingFilter{})
	must(t, err)
	if len(fs) != 1 {
		t.Fatalf("le constat reste, masqué : %d", len(fs))
	}
	f := fs[0]
	if f.Relevance != relevance.Unlikely || len(f.Reasons) == 0 || f.Reasons[0].Code != "version_unknown" {
		t.Errorf("pertinence : %s %+v", f.Relevance, f.Reasons)
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if plan.Urgent != 0 {
		t.Errorf("version non déterminée : jamais urgent (%d)", plan.Urgent)
	}
}
