package remote

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// Le contrat v0.2 reste intact : sans paramètre, tous les constats sont renvoyés ;
// les champs de pertinence s'ajoutent et un filtre facultatif masque le bruit.
func TestRelevanceFieldsAndFilter(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "express", Version: "4"}, {Ecosystem: "Debian:12", Name: "perl", Version: "5.36"}}, ""))
	must(e.st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:web", Kind: "container", Name: "web", Source: "image:web", CoolifyGit: "me/web main abc1234"}}, ""))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-x", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2026-1"}}))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-CVE-2026-2", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-2"}}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "express", Version: "4"}, []store.PkgVuln{{VulnID: "GHSA-x"}}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "perl", Version: "5.36"}, []store.PkgVuln{{VulnID: "DEBIAN-CVE-2026-2"}}))

	// Le chemin de lecture ne demande aucune session : on passe par les fonctions de conversion.
	all, err := e.st.Findings(ctx, store.FindingFilter{Limit: 100})
	must(err)
	fs := FindingsOf(all)
	if len(fs) != 2 {
		t.Fatalf("%d constats", len(fs))
	}
	byID := map[string]Finding{}
	for _, f := range fs {
		byID[f.VulnID] = f
	}
	if f := byID["GHSA-x"]; f.Relevance != "relevant" || f.Reasons == nil {
		t.Errorf("GHSA-x: %+v", f)
	}
	f := byID["DEBIAN-CVE-2026-2"]
	if f.Relevance != "unlikely" || len(f.Reasons) == 0 || f.Reasons[0].Basis != "assumed" || f.Reasons[0].Text == "" {
		t.Errorf("perl: %+v", f)
	}
	// Les champs existants sont toujours là, avec leur priorité brute.
	if f.Severity != "CRITICAL" || f.Priority == 0 || f.Level == "" {
		t.Errorf("champs existants: %+v", f)
	}
	sum, err := BuildSummary(ctx, e.st, "i", "v")
	must(err)
	if sum.Counts.High+sum.Counts.Critical != 2 || sum.Noise != 1 || sum.Relevant.High != 1 || sum.Relevant.Critical != 0 {
		t.Errorf("résumé: counts %+v pertinentes %+v bruit %d", sum.Counts, sum.Relevant, sum.Noise)
	}
	if len(sum.Targets) != 1 || sum.Targets[0].Noise != 1 {
		t.Errorf("cible: %+v", sum.Targets)
	}
}
