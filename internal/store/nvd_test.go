package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
)

func TestNVDFillsMissingScore(t *testing.T) {
	ctx := context.Background()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []Pkg{{Ecosystem: "npm", Name: "vite", Version: "5"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []Target{{ID: "vps1/container:web", Kind: "container", Name: "web", Source: "image:web", CoolifyGit: "git@x:y"}}, ""))
	must(st.UpsertVuln(ctx, Vuln{ID: "GHSA-new", CVEs: []string{"CVE-2026-7"}}))
	must(st.UpsertVuln(ctx, Vuln{ID: "GHSA-old", Severity: "LOW", Score: 3, CVEs: []string{"CVE-2026-8"}}))
	must(st.SetPackageVulns(ctx, PkgKey{Ecosystem: "npm", Name: "vite", Version: "5"}, []PkgVuln{{VulnID: "GHSA-new"}, {VulnID: "GHSA-old"}}))

	cves, err := st.CVEsForNVD(ctx, 2*time.Hour, 10)
	if err != nil || len(cves) != 1 || cves[0] != "CVE-2026-7" {
		t.Fatalf("CVE à demander : %v %v", cves, err)
	}
	must(st.SaveNVD(ctx, []intel.CVSS{{CVE: "CVE-2026-7", Severity: "CRITICAL", Score: 9.1}}))
	if cves, _ = st.CVEsForNVD(ctx, 2*time.Hour, 10); len(cves) != 0 {
		t.Errorf("CVE notée redemandée : %v", cves)
	}
	fs, err := st.Findings(ctx, FindingFilter{All: true, Limit: 10})
	must(err)
	for _, f := range fs {
		if f.VulnID == "GHSA-new" && (f.Score != 9.1 || f.Severity != "CRITICAL") {
			t.Errorf("score NIST non appliqué : %+v", f)
		}
		if f.VulnID == "GHSA-old" && f.Score != 3 {
			t.Errorf("score de l'avis remplacé : %+v", f)
		}
	}
}
