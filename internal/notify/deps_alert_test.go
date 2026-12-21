package notify

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

// L'alerte d'un geste de dépendances dit quel paquet monter à quelle version, et son lien
// mène au geste lui-même ; la première ligne garde son format.
func TestDepsAlertNamesPackageAndLinksToGesture(t *testing.T) {
	e := newNoiseEnv(t)
	got := capture(t, e)
	e.n.Link = "https://argonis.exemple.fr/"
	ctx := context.Background()
	const pkg = "org.apache.logging.log4j:log4j-core"
	e.must(e.st.ReplacePackages(ctx, "image:factures", []store.Pkg{{Ecosystem: "Maven", Name: pkg, Version: "2.14.1", Location: "app/lib/log4j-core-2.14.1.jar"}}, ""))
	e.must(e.st.SyncTargets(ctx, "srv", []store.Target{{
		ID: "srv/container:factures-app", Kind: "container", Name: "factures-app", Source: "image:factures",
		Image: "factures-app:latest", Own: true, Built: true, CoolifyFQDN: "https://factures.exemple.org",
	}}, ""))
	var pvs []store.PkgVuln
	for id, fixed := range map[string]string{"GHSA-jfh8-c2jp-5v3q": "2.15.0", "GHSA-7rjr-3q55-vv33": "2.16.0", "GHSA-p6xc-xr62-6r2g": "2.17.0", "GHSA-8489-44mv-ggj8": "2.25.4"} {
		e.must(e.st.UpsertVuln(ctx, store.Vuln{ID: id, Severity: "CRITICAL", Score: 10, CVEs: []string{"CVE-" + id}}))
		pvs = append(pvs, store.PkgVuln{VulnID: id, Fixed: fixed})
	}
	e.must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Maven", Name: pkg, Version: "2.14.1"}, pvs))
	e.must(e.st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-GHSA-jfh8-c2jp-5v3q"}, {CVE: "CVE-GHSA-7rjr-3q55-vv33"}}))
	e.must(e.n.Run(ctx))
	if len(*got) != 1 {
		t.Fatalf("%d messages : %q", len(*got), *got)
	}
	lines := strings.Split((*got)[0], "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "ARGONIS [10.0/10] #") || !strings.HasSuffix(lines[0], " - factures-app") {
		t.Fatalf("format de l'alerte :\n%s", (*got)[0])
	}
	if !strings.HasPrefix(lines[1], "Monter log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) : corrige 4 failles nouvelles, dont GHSA-") ||
		!strings.HasSuffix(lines[1], "(exploitée).") {
		t.Errorf("résumé : %q", lines[1])
	}
	plan, err := e.st.Actions(ctx, "", "")
	e.must(err)
	if want := "https://argonis.exemple.fr/correctifs#" + store.Anchor(plan.Actions[0].ID) + " "; !strings.HasPrefix(lines[2], want) {
		t.Errorf("lien : %q, attendu %q", lines[2], want)
	}
}

// Des noms longs ne coupent pas la version cible : les fichiers tombent d'abord.
func TestDepsSummaryDropsFilesFirst(t *testing.T) {
	long := strings.Repeat("x", 60)
	a := &store.Action{Kind: store.ActDeps, Title: "Mettre à jour les dépendances Maven de app", Packages: []store.ActionPackage{
		{Name: "g:" + long, From: "1.0", To: "2.0", Where: "app/lib/" + long + ".jar"},
	}}
	s := gestureSummary(a, nil, 2, "GHSA-1 (exploitée)")
	if strings.Contains(s, "/app/lib") || !strings.Contains(s, long+" 1.0 → 2.0 : corrige 2 failles nouvelles") {
		t.Errorf("résumé : %q", s)
	}
}

// Relecture : l'alerte nomme d'abord les paquets qui portent les failles nouvelles, sans toucher
// à l'ordre du geste (partagé).
func TestDepsSummaryNamesFreshPackagesFirst(t *testing.T) {
	ps := []store.ActionPackage{{Name: "a", From: "1", To: "2"}, {Name: "b", From: "1", To: "2"}, {Name: "c", From: "1", To: "2"}, {Name: "d", From: "1", To: "2"}, {Name: "e", From: "1", To: "3"}}
	a := &store.Action{Kind: store.ActDeps, Packages: ps}
	fs := []store.Finding{{FindingPackage: &store.FindingPackage{Package: "e", Version: "1"}}}
	if s := gestureSummary(a, fs, 2, "GHSA-e"); !strings.HasPrefix(s, "Monter e 1 → 3, a 1 → 2, b 1 → 2 et 2 autres : ") {
		t.Errorf("résumé : %q", s)
	}
	if a.Packages[0].Name != "a" {
		t.Error("l'ordre du geste a changé")
	}
}
