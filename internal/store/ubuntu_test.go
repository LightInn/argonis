package store

import (
	"context"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
)

// Une décision d'Ubuntu lue pour une CVE range le constat de l'hôte Ubuntu, sans toucher aux
// décisions de Debian ; couper la source l'oublie, couper Debian ne touche pas à Ubuntu.
func TestUbuntuStatusInSnapshot(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	const ub = "Ubuntu:24.04"
	old := time.Now().Add(-400 * 24 * time.Hour)
	must(t, st.ReplacePackages(ctx, "host:u", []Pkg{{Ecosystem: ub, Name: "binutils", Version: "2.42-4ubuntu2", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.SyncTargets(ctx, "u", []Target{{ID: "u/host", Kind: "host", Name: "u", Source: "host:u"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "UBUNTU-CVE-2025-5000", Details: "Overflow in objdump.", Severity: "MEDIUM", Score: 5.5, CVEs: []string{"CVE-2025-5000"}, Published: old}))
	must(t, st.SetPackageVulns(ctx, PkgKey{ub, "binutils", "2.42-4ubuntu2"}, []PkgVuln{{VulnID: "UBUNTU-CVE-2025-5000"}}))
	must(t, st.SaveEPSS(ctx, []string{"CVE-2025-5000"}, []intel.EPSS{{CVE: "CVE-2025-5000", Score: 0.05}}))
	must(t, st.ReplaceDistroStatus(ctx, []string{"Debian:13"}, []intel.DistroStatus{{Ecosystem: "Debian:13", Source: "binutils", CVE: "CVE-2025-5000", Status: intel.DistroIgnored}}))
	level := func() (string, []relevance.Reason) {
		fs, err := st.Findings(ctx, FindingFilter{All: true, Limit: 10})
		must(t, err)
		if len(fs) != 1 {
			t.Fatalf("constats : %d", len(fs))
		}
		return fs[0].Relevance, fs[0].Reasons
	}
	if l, _ := level(); l != relevance.Relevant {
		t.Fatalf("sans décision d'Ubuntu : %s", l)
	}
	if todo, _ := st.UbuntuToCheck(ctx, time.Now(), 10); len(todo) != 1 || todo[0] != "CVE-2025-5000" {
		t.Fatalf("à lire : %v", todo)
	}
	must(t, st.SaveUbuntuStatus(ctx, "CVE-2025-5000", []intel.DistroStatus{{Ecosystem: ub, Source: "binutils", CVE: "CVE-2025-5000", Status: intel.DistroPostponed, Note: "waiting on upstream"}}, time.Now()))
	l, rs := level()
	if l != relevance.Unlikely || rs[0].Code != "distro_postponed" || rs[0].Text != "Ubuntu reporte le correctif : « waiting on upstream »." {
		t.Errorf("décision d'Ubuntu : %s %+v", l, rs)
	}
	if todo, _ := st.UbuntuToCheck(ctx, time.Now().Add(-time.Hour), 10); len(todo) != 0 {
		t.Errorf("relue trop tôt : %v", todo)
	}
	must(t, st.ClearDistroStatus(ctx))
	if l, _ := level(); l != relevance.Unlikely {
		t.Error("couper Debian a effacé Ubuntu")
	}
	must(t, st.ClearUbuntuStatus(ctx))
	if l, _ := level(); l != relevance.Relevant {
		t.Error("source coupée encore appliquée")
	}
}
