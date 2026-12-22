package store

import (
	"context"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
)

// seedKernel : une machine Ubuntu dont le noyau porte deux CVE, l'avis USN qui les annonce avec une
// troisième, et la notice de correctif à chaud qui regroupe tout.
func seedKernel(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	linux := PkgKey{"Ubuntu:24.04", "linux", "6.8.0-100.100"}
	must(t, st.ReplacePackages(ctx, "host:vps1", []Pkg{{Ecosystem: linux.Ecosystem, Name: linux.Name, Version: linux.Version, Dep: "system"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{{ID: "vps1/host", Kind: KindHost, Name: "vps1", Source: "host:vps1", KernelPkgs: []string{"linux 6.8.0-100.100"}, Livepatch: "lkp_Ubuntu_6_8_0_100_100_generic_123"}}, ""))
	for _, v := range []Vuln{
		{ID: "UBUNTU-CVE-2026-52910", CVEs: []string{"CVE-2026-52910"}, Severity: "HIGH", Score: 7.8, Summary: "use after free"},
		{ID: "UBUNTU-CVE-2026-1000", CVEs: []string{"CVE-2026-1000"}, Severity: "MEDIUM", Score: 5, Summary: "leak"},
		{ID: "USN-7000-1", CVEs: []string{"CVE-2026-52910", "CVE-2026-1000"}, Severity: "HIGH", Score: 7.8, Summary: "linux vulnerabilities"},
		{ID: "USN-7001-1", CVEs: []string{"CVE-2026-52910", "CVE-2026-2000"}, Severity: "HIGH", Score: 7.8, Summary: "linux vulnerabilities"},
		{ID: "LSN-0123-1", CVEs: []string{"CVE-2026-52910", "CVE-2026-3000"}, Severity: "HIGH", Score: 7.8, Summary: "Kernel Live Patch Security Notice"},
	} {
		must(t, st.UpsertVuln(ctx, v))
	}
	must(t, st.SetPackageVulns(ctx, linux, []PkgVuln{
		{VulnID: "UBUNTU-CVE-2026-52910"}, {VulnID: "UBUNTU-CVE-2026-1000"}, {VulnID: "USN-7000-1", Fixed: "6.8.0-101.101"}, {VulnID: "USN-7001-1", Fixed: "6.8.0-102.102"}, {VulnID: "LSN-0123-1", Fixed: "123.1"},
	}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-52910", Name: "Linux Kernel Use-After-Free", Vendor: "Linux", Product: "Kernel"}}))
	return st
}

// Issue 52 : une faille du noyau compte une fois ; ses avis en sont des références.
func TestGroupedAdvisoriesFold(t *testing.T) {
	ctx := context.Background()
	st := seedKernel(t)
	fs, err := st.Findings(ctx, FindingFilter{All: true})
	must(t, err)
	got := map[string]Finding{}
	for _, f := range fs {
		got[f.VulnID] = f
	}
	if len(fs) != 4 || got["USN-7000-1"].FindingVuln != nil {
		t.Fatalf("%d constats : %v", len(fs), got)
	}
	cve := got["UBUNTU-CVE-2026-52910"]
	if !cve.KEV || cve.Fixed != "6.8.0-101.101" || !slices.Equal(cve.Refs, []string{"LSN-0123-1", "USN-7000-1", "USN-7001-1"}) {
		t.Errorf("CVE : %+v corrigée en %q", *cve.FindingVuln, cve.Fixed)
	}
	// Ce qu'un avis a en propre reste un constat, sans l'exploitation d'une CVE déjà comptée.
	own := got["USN-7001-1"]
	if own.KEV || !slices.Equal(own.CVEs, []string{"CVE-2026-2000"}) || own.Relevance != "relevant" {
		t.Errorf("avis en partie nouveau : %+v", *own.FindingVuln)
	}
	lsn := got["LSN-0123-1"]
	if lsn.Relevance == "relevant" || lsn.KEV || lsn.Reasons[0].Code != "livepatch_notice" {
		t.Errorf("notice de correctif à chaud : %s %+v", lsn.Relevance, lsn.Reasons)
	}

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Kernels) != 1 || !slices.Equal(plan.Kernels[0].Exploited, []string{"UBUNTU-CVE-2026-52910"}) || plan.Kernels[0].Fixes != 3 || plan.Kernels[0].Livepatch == "" {
		t.Errorf("noyau : %+v", plan.Kernels)
	}
	ids, err := st.AdvisoryCVEs(ctx, "USN-7000-1")
	must(t, err)
	if len(ids) != 2 {
		t.Errorf("failles de l'avis : %v", ids)
	}
	if fs, err = st.Findings(ctx, FindingFilter{Query: "usn-7000", All: true}); err != nil || len(fs) != 2 {
		t.Errorf("recherche par avis : %d %v", len(fs), err)
	}
}

// Un avis replié ne passe pas pour une faille corrigée dans l'historique.
func TestFoldedAdvisoryLeavesNoEvent(t *testing.T) {
	ctx := context.Background()
	st := seedKernel(t)
	must(t, st.RecordHistory(ctx))
	// La base d'une version qui comptait encore l'avis comme un constat.
	_, err := st.db.ExecContext(ctx, `INSERT INTO history_open(target_id, vuln_id, ecosystem, package, version, opened_at) VALUES ('vps1/host', 'USN-7000-1', 'Ubuntu:24.04', 'linux', '6.8.0-100.100', '2026-01-01T00:00:00Z')`)
	must(t, err)
	must(t, st.RecordHistory(ctx))
	var events, open int
	must(t, st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_events`).Scan(&events))
	must(t, st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_open WHERE vuln_id = 'USN-7000-1'`).Scan(&open))
	if events != 0 || open != 0 {
		t.Errorf("%d événements, %d ligne ouverte", events, open)
	}
}
