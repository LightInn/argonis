package store

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/relevance"
)

// Une image construite sur la machine (docker compose build, sans registre) est développée par
// vous : les failles de ses dépendances sont en avant, et la fiche dit pourquoi. « Utilisé tel
// quel », choisi sur la fiche (image d'un éditeur chargée par docker load), l'emporte.
func TestBuiltImageIsOwn(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	must(t, st.ReplacePackages(ctx, "image:app", []Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GHSA-lodash", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2026-0001"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}, []PkgVuln{{VulnID: "GHSA-lodash", Fixed: "4.17.21"}}))
	sync := func(built bool) {
		must(t, st.SyncTargets(ctx, "vps1", []Target{
			{ID: "vps1/container:app-web-1", Kind: KindContainer, Name: "app-web-1", Image: "app-web", Source: "image:app", Own: built, Built: built},
		}, ""))
	}
	relevant := func() int {
		fs, err := st.Findings(ctx, FindingFilter{Relevance: relevance.Relevant})
		must(t, err)
		return len(fs)
	}

	sync(false) // secondaire plus ancien, ou image d'un registre : utilisée telle quelle
	if ts, err := st.TargetSummary(ctx, "vps1/container:app-web-1"); err != nil || ts.Origin != OriginUsed || ts.OriginWhy() != "" || relevant() != 0 {
		t.Fatalf("avant : %v %q %q %d", err, ts.Origin, ts.OriginWhy(), relevant())
	}
	sync(true)
	ts, err := st.TargetSummary(ctx, "vps1/container:app-web-1")
	if err != nil || ts.Origin != OriginOwn || ts.OriginWhy() != "image construite sur cette machine" || relevant() != 1 {
		t.Fatalf("construite ici : %v %q %q %d", err, ts.Origin, ts.OriginWhy(), relevant())
	}
	must(t, st.SetOrigin(ctx, "vps1/container:app-web-1", OriginUsed))
	if ts, err = st.TargetSummary(ctx, "vps1/container:app-web-1"); err != nil || ts.Origin != OriginUsed || relevant() != 0 {
		t.Fatalf("utilisé tel quel, choisi sur la fiche : %v %q %d", err, ts.Origin, relevant())
	}
}
