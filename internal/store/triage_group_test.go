package store

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
)

// seedVite : la même faille de vite sur trois images du projet paiement (deux versions de vite)
// et sur une image d'un autre projet ; vite n'y est tiré que par vitest.
func seedVite(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	vite := func(v string) []Pkg {
		return []Pkg{{Ecosystem: "npm", Name: "vite", Version: v, Location: "app/node_modules/vite/package.json", DevOnly: true, Dep: "indirect", Path: "vitest > vite"}}
	}
	must(t, st.ReplacePackages(ctx, "image:api", vite("5.4.21"), ""))
	must(t, st.ReplacePackages(ctx, "image:front", vite("6.0.1"), ""))
	must(t, st.ReplacePackages(ctx, "image:autre", vite("5.4.21"), ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:api", Kind: KindContainer, Name: "api", Source: "image:api", Project: "paiement", CoolifyGit: "forge.exemple.fr/paiement/api"},
		{ID: "vps1/container:api-2", Kind: KindContainer, Name: "api-2", Source: "image:api", Project: "paiement", CoolifyGit: "forge.exemple.fr/paiement/api"},
		{ID: "vps1/container:front", Kind: KindContainer, Name: "front", Source: "image:front", Project: "paiement", CoolifyGit: "forge.exemple.fr/paiement/front"},
		{ID: "vps1/container:autre", Kind: KindContainer, Name: "autre", Source: "image:autre", Project: "catalogue", CoolifyGit: "forge.exemple.fr/catalogue/web"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GHSA-vite", Severity: "HIGH", Score: 7.5, Summary: "Vite dev server: server.fs.deny bypass"}))
	for _, v := range []string{"5.4.21", "6.0.1"} {
		must(t, st.SetPackageVulns(ctx, PkgKey{Ecosystem: "npm", Name: "vite", Version: v}, []PkgVuln{{VulnID: "GHSA-vite", Fixed: "6.0.9"}}))
	}
	return st
}

// Issues 40 et 41 : une décision pour tous les constats d'un avis sur un paquet dans un projet,
// avec la justification qu'Argonis connaît.
func TestTriageGroup(t *testing.T) {
	ctx := context.Background()
	st := seedVite(t)
	g, err := st.TriageGroupOf(ctx, "vps1/container:api", "GHSA-vite")
	must(t, err)
	if g.Project != "paiement" || g.Findings != 3 || !slices.Equal(g.Targets, []string{"vps1/container:api", "vps1/container:api-2", "vps1/container:front"}) {
		t.Fatalf("groupe : %+v", g)
	}
	if g.Status != StatusAccepted || !strings.Contains(g.Note, "Dépendance de développement, via vitest > vite.") {
		t.Errorf("proposition : %q %q", g.Status, g.Note)
	}
	if g.Replaced != 0 {
		t.Errorf("déjà décidés : %d", g.Replaced)
	}
	// Une décision déjà posée sur une autre cible du groupe sera remplacée : le groupe le dit.
	must(t, st.SetTriage(ctx, "vps1/container:api-2", "GHSA-vite", StatusInProgress, "", time.Time{}))
	if g, err = st.TriageGroupOf(ctx, "vps1/container:api", "GHSA-vite"); err != nil || g.Replaced != 1 || g.Findings != 3 {
		t.Errorf("après une décision sur api-2 : %+v %v", g, err)
	}
	if _, err := st.TriageGroupOf(ctx, "vps1/container:api", "GHSA-autre"); err == nil {
		t.Error("constat inconnu accepté")
	}
	if _, err := st.SetTriageGroup(ctx, "vps1/container:api", "GHSA-vite", StatusFalsePositive, "", time.Time{}); err == nil {
		t.Error("faux positif sans justification accepté")
	}
	g, err = st.SetTriageGroup(ctx, "vps1/container:api", "GHSA-vite", g.Status, g.Note, time.Time{})
	must(t, err)
	if g.Findings != 3 {
		t.Errorf("décidés : %d", g.Findings)
	}
	fs, err := st.Findings(ctx, FindingFilter{VulnID: "GHSA-vite", All: true})
	must(t, err)
	for _, f := range fs {
		want := StatusAccepted
		if f.Project == "catalogue" {
			want = StatusOpen
		}
		if f.Status != want || (want != StatusOpen && f.Note != g.Note) {
			t.Errorf("%s %s : %s %q", f.TargetName, f.Version, f.Status, f.Note)
		}
	}
	// L'historique garde une ligne par cible, après celle de la décision sur api-2.
	var n int
	must(t, st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_log WHERE vuln_id='GHSA-vite'`).Scan(&n))
	if n != 4 {
		t.Errorf("historique : %d lignes", n)
	}
}

// Rien de constaté, rien de proposé : une hypothèse ne suffit pas à écarter un constat.
func TestSuggestNeedsFacts(t *testing.T) {
	for _, c := range []struct {
		f    Finding
		want string
	}{
		{Finding{
			FindingTarget: &FindingTarget{}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}, Relevance: "unused",
			Reasons: []relevance.Reason{{Code: "dev_only", Text: "Dépendance de développement.", Basis: "detected"}},
		}, StatusFalsePositive},
		{Finding{
			FindingTarget: &FindingTarget{}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}, Relevance: "unlikely",
			Reasons: []relevance.Reason{{Code: "surface_not_installed", Text: "Composant absent.", Basis: "detected"}},
		}, StatusAccepted},
		{Finding{
			FindingTarget: &FindingTarget{}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}, Relevance: "unlikely",
			Reasons: []relevance.Reason{{Code: "local_vector", Text: "Vecteur local.", Basis: "assumed"}},
		}, ""},
		{Finding{
			FindingTarget: &FindingTarget{}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}, Relevance: "relevant",
			Reasons: []relevance.Reason{{Code: "kev", Text: "Exploitée.", Basis: "detected"}},
		}, ""},
	} {
		if st, _ := Suggest(&c.f); st != c.want {
			t.Errorf("%s %v : %q, attendu %q", c.f.Relevance, c.f.Reasons, st, c.want)
		}
	}
}
