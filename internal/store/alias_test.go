package store

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
)

const nistBrotli = "The Brotli decoder in google/brotli before 1.2.1 has a heap overflow."

// Issue 50 : à quel paquet s'applique l'exploitation d'une CVE.
func TestForeignPackage(t *testing.T) {
	kev := func(vendor, product string) exploitHit { return exploitHit{vendor: vendor, product: product} }
	for _, c := range []struct {
		name, eco, pkg string
		hit            exploitHit
		text, nist     string
		own, want      bool
	}{
		{"réimplémentation Go", "Go", "github.com/andybalholm/brotli", kev("Google", "Brotli"), "Heap overflow in github.com/andybalholm/brotli", "", false, true},
		{"réimplémentation, notée", "Go", "github.com/andybalholm/brotli", kev("", ""), "", nistBrotli, true, true},
		{"le dépôt visé", "Go", "github.com/google/brotli", kev("Google", "Brotli"), "", nistBrotli, false, false},
		{"dépôt cité, éditeur inconnu", "Go", "github.com/opencontainers/runc", kev("Open Container Initiative", "runc"), "", "See opencontainers/runc.", false, false},
		{"protocole", "Go", "golang.org/x/net", kev("IETF", "HTTP/2"), "HTTP/2 rapid reset", "", false, false},
		{"éditeur dans le nom", "Maven", "org.apache.logging.log4j:log4j-core", kev("Apache", "Log4j2"), "", "", true, false},
		{"produit dans le nom", "npm", "react-server-dom-webpack", kev("Meta", "React Server Components"), "", "", false, false},
		{"produit embarqué, cité", "npm", "sharp", kev("Google", "Chromium WebP"), "sharp bundles a vulnerable webp", "", false, false},
		{"avis noté", "npm", "autre", kev("Google", "Brotli"), "", "", true, false},
		{"rien en commun", "PyPI", "autre", kev("Google", "Brotli"), "", "", false, true},
		{"rien de connu", "PyPI", "autre", kev("", ""), "", "", false, false},
		{"paquet de distribution", "Debian:12", "libautre", kev("Google", "Brotli"), "", "", false, false},
	} {
		if got := foreignPackage(PkgKey{Ecosystem: c.eco, Name: c.pkg}, c.hit, prose(c.text), c.nist, c.own); got != c.want {
			t.Errorf("%s : %v, attendu %v", c.name, got, c.want)
		}
	}
}

// Le cas de l'issue 50 : la CVE du décodeur C, en alias d'un avis Go sans score, n'en fait pas une
// faille exploitée ni urgente ; le vrai paquet le reste.
func TestAliasExploitationNotInherited(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	const cve = "CVE-2026-111497"
	add := func(name, eco, pkg, vuln string) {
		must(t, st.ReplacePackages(ctx, "image:"+name, []Pkg{{Ecosystem: eco, Name: pkg, Version: "1.0.0", Location: "app/x", Dep: "direct"}}, ""))
		must(t, st.SetPackageVulns(ctx, PkgKey{Ecosystem: eco, Name: pkg, Version: "1.0.0"}, []PkgVuln{{VulnID: vuln, Fixed: "1.2.1"}}))
	}
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GO-2026-6888", Severity: "UNKNOWN", CVEs: []string{cve}, Summary: "Heap overflow in github.com/andybalholm/brotli"}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GO-2026-1", Severity: "UNKNOWN", CVEs: []string{cve}, Summary: "Heap overflow in github.com/google/brotli"}))
	add("a", "Go", "github.com/andybalholm/brotli", "GO-2026-6888")
	add("b", "Go", "github.com/andybalholm/brotli", "GO-2026-6888")
	add("c", "Go", "github.com/google/brotli", "GO-2026-1")
	var ts []Target
	for name, project := range map[string]string{"a": "un", "b": "deux", "c": "deux"} {
		ts = append(ts, Target{ID: "vps1/container:" + name, Kind: KindContainer, Name: name, Source: "image:" + name, Project: project, CoolifyGit: "forge.exemple.fr/x/" + name})
	}
	must(t, st.SyncTargets(ctx, "vps1", ts, ""))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: cve, Name: "Google Brotli Heap Overflow", Vendor: "Google", Product: "Brotli"}}))
	must(t, st.SaveEPSS(ctx, []string{cve}, []intel.EPSS{{CVE: cve, Score: 0.99999}}))
	must(t, st.SaveNVD(ctx, []intel.CVSS{{CVE: cve, Severity: "CRITICAL", Score: 9.8, Description: nistBrotli}}))
	fs, err := st.Findings(ctx, FindingFilter{All: true})
	must(t, err)
	seen := 0
	for _, f := range fs {
		if f.Package == "github.com/google/brotli" {
			if !f.KEV || f.Inherited != "" {
				t.Errorf("le paquet visé : %+v", *f.FindingVuln)
			}
			continue
		}
		seen++
		if f.KEV || f.EPSSKnown || f.Score != 0 || f.Inherited != cve || f.Level() == PriorityUrgent {
			t.Errorf("alias : %+v, priorité %d", *f.FindingVuln, f.Priority)
		}
		i := slices.IndexFunc(f.Reasons, func(r relevance.Reason) bool { return r.Code == "alias_exploit" })
		if i < 0 || !strings.Contains(f.Reasons[i].Text, "héritée de l'alias "+cve+" (autre implémentation)") {
			t.Errorf("raisons : %+v", f.Reasons)
		}
	}
	if seen != 2 {
		t.Fatalf("%d constats de l'avis, attendu 2", seen)
	}

	// Le faux positif se pose partout, tous projets confondus.
	g, err := st.TriageGroupOf(ctx, "vps1/container:a", "GO-2026-6888")
	must(t, err)
	if g.Findings != 1 || g.AllFindings != 2 || g.AllTargets != 2 {
		t.Errorf("groupe : %+v", g)
	}
	g, err = st.SetTriageEverywhere(ctx, "vps1/container:a", "GO-2026-6888", StatusFalsePositive, "autre implémentation", time.Time{})
	must(t, err)
	if g.Findings != 2 {
		t.Errorf("décidés : %+v", g)
	}
	fs, err = st.Findings(ctx, FindingFilter{VulnID: "GO-2026-6888", All: true})
	must(t, err)
	for _, f := range fs {
		if f.Status != StatusFalsePositive {
			t.Errorf("%s : %s", f.TargetID, f.Status)
		}
	}
}
