package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
)

// kernelPlan : un hôte Debian 13 dont le noyau qui tourne (linux 6.12.48-1) a des failles, avec ou
// sans correctif, et un paquet ordinaire (openssl) à mettre à jour.
func kernelPlan(t *testing.T, kernel []PkgVuln, kev ...string) ActionPlan {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:h1", []Pkg{
		{Ecosystem: "Debian:13", Name: "linux", Version: "6.12.48-1", Location: "var/lib/dpkg/status"},
		{Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1-1", Location: "var/lib/dpkg/status"},
	}, ""))
	must(t, st.SyncTargets(ctx, "h1", []Target{
		{ID: "h1/host", Kind: "host", Name: "h1", Source: "host:h1", State: "running", KernelPkgs: []string{"linux 6.12.48-1"}},
	}, ""))
	for _, v := range kernel {
		must(t, st.UpsertVuln(ctx, Vuln{ID: v.VulnID, Severity: "HIGH", Score: 7.8}))
	}
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-SSL", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "linux", "6.12.48-1"}, kernel))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "openssl", "3.5.1-1"}, []PkgVuln{{VulnID: "DEBIAN-SSL", Fixed: "3.5.1-2"}}))
	if len(kev) > 0 {
		var cves []string
		for _, id := range kev {
			must(t, st.UpsertVuln(ctx, Vuln{ID: id, Severity: "HIGH", Score: 7.8, CVEs: []string{"CVE-" + id}}))
			cves = append(cves, "CVE-"+id)
		}
		var entries []intel.KEV
		for _, c := range cves {
			entries = append(entries, intel.KEV{CVE: c})
		}
		must(t, st.ReplaceKEV(ctx, entries))
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	return plan
}

func kernelVulns(n int, fixed string) []PkgVuln {
	out := make([]PkgVuln, n)
	for i := range out {
		out[i] = PkgVuln{VulnID: fmt.Sprintf("DEBIAN-K%03d", i), Fixed: fixed}
	}
	return out
}

func byKind(plan ActionPlan, kind string) []Action {
	var out []Action
	for _, a := range plan.Actions {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

// Des dizaines de failles du noyau sans correctif publié : aucun geste, la machine est dite « rien
// à faire avant le prochain noyau », ses failles sont en attente ; le paquet ordinaire reste un geste.
func TestKernelWithoutFixWaits(t *testing.T) {
	plan := kernelPlan(t, kernelVulns(40, ""))
	if len(byKind(plan, ActKernel)) != 0 {
		t.Errorf("aucun geste du noyau attendu : %+v", byKind(plan, ActKernel))
	}
	if h := byKind(plan, ActHost); len(h) != 1 || h[0].Fixes != 1 {
		t.Errorf("le geste des paquets système ne corrige qu'openssl : %+v", h)
	}
	if len(plan.Kernels) != 1 || plan.Kernels[0].State != KernelWaiting || plan.Kernels[0].Waiting != 40 || plan.Kernels[0].Action != "" {
		t.Fatalf("noyau : %+v", plan.Kernels)
	}
	if plan.Waiting != 40 || plan.Fixable != 1 || plan.Open != 41 {
		t.Errorf("comptes : open %d, fixable %d, waiting %d", plan.Open, plan.Fixable, plan.Waiting)
	}
}

// Un noyau publié corrige une partie des failles : un seul geste « mettre à jour puis redémarrer »,
// séparé des autres paquets ; le reste attend.
func TestKernelUpdateThenReboot(t *testing.T) {
	plan := kernelPlan(t, append(kernelVulns(3, "6.12.57-1"), PkgVuln{VulnID: "DEBIAN-KX"}))
	k := byKind(plan, ActKernel)
	if len(k) != 1 || k[0].Fixes != 3 || !strings.HasPrefix(k[0].Title, "Mettre à jour le noyau de h1 puis redémarrer") {
		t.Fatalf("geste du noyau : %+v", k)
	}
	if s := strings.Join(k[0].Steps, "\n"); !strings.Contains(s, "Redémarrer ensuite h1") || !strings.Contains(k[0].Command, "apt") {
		t.Errorf("étapes : %s / %q", s, k[0].Command)
	}
	if h := byKind(plan, ActHost); len(h) != 1 || h[0].Fixes != 1 {
		t.Errorf("le noyau ne doit pas rester dans les paquets système : %+v", h)
	}
	if len(plan.Kernels) != 1 || plan.Kernels[0].State != KernelUpdate || plan.Kernels[0].Fixes != 3 || plan.Kernels[0].Waiting != 1 || plan.Kernels[0].Action != k[0].ID {
		t.Errorf("noyau : %+v", plan.Kernels)
	}
}

// Une faille du noyau exploitée en vrai reste urgente et nommée, avec ou sans correctif.
func TestKernelExploitedStaysUrgentAndNamed(t *testing.T) {
	plan := kernelPlan(t, []PkgVuln{{VulnID: "KEV1", Fixed: "6.12.57-1"}, {VulnID: "KEV2"}, {VulnID: "DEBIAN-K1"}}, "KEV1", "KEV2")
	k := byKind(plan, ActKernel)
	if len(k) != 1 || !k[0].Urgent || !strings.Contains(strings.Join(k[0].Steps, "\n"), "exploitées en vrai : KEV1") {
		t.Fatalf("geste du noyau : %+v", k)
	}
	if plan.Actions[0].Kind != ActKernel {
		t.Errorf("le geste urgent passe en tête : %+v", plan.Actions[0])
	}
	ks := plan.Kernels[0]
	if !ks.Urgent || !slices.Equal(ks.Exploited, []string{"KEV1", "KEV2"}) {
		t.Errorf("noyau : %+v", ks)
	}
}
