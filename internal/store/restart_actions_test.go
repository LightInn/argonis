package store

import (
	"context"
	"strings"
	"testing"
)

func restartPlan(t *testing.T, host Target, kernel []PkgVuln) ActionPlan {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:h1", []Pkg{
		{Ecosystem: "Debian:13", Name: "linux", Version: "6.12.48-1", Location: "var/lib/dpkg/status"},
	}, ""))
	host.ID, host.Kind, host.Name, host.Source, host.State, host.KernelPkgs = "h1/host", "host", "h1", "host:h1", "running", []string{"linux 6.12.48-1"}
	must(t, st.SyncTargets(ctx, "h1", []Target{host}, ""))
	for _, v := range kernel {
		must(t, st.UpsertVuln(ctx, Vuln{ID: v.VulnID, Severity: "HIGH", Score: 7.8}))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "linux", "6.12.48-1"}, kernel))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	return plan
}

// Des services tournent sur une bibliothèque remplacée : un geste court, la commande qui les
// redémarre, aucune faille de plus comptée.
func TestRestartServices(t *testing.T) {
	plan := restartPlan(t, Target{RestartServices: []string{"nginx.service", "postgresql@15-main.service"}}, nil)
	r := byKind(plan, ActRestart)
	if len(r) != 1 || r[0].Title != "Redémarrer nginx et postgresql@15-main sur h1" || r[0].Fixes != 0 || r[0].Restart == nil {
		t.Fatalf("geste : %+v", r)
	}
	if r[0].Command != "sudo systemctl restart nginx.service 'postgresql@15-main.service'" {
		t.Errorf("commande : %q", r[0].Command)
	}
	if plan.Open != 0 || plan.Fixable != 0 {
		t.Errorf("aucune faille comptée : %+v", plan)
	}
}

// La machine attend un redémarrage, sans geste du noyau : « Redémarrer h1 », avec les paquets
// qui l'ont demandé et les services qu'il relance.
func TestRestartMachine(t *testing.T) {
	plan := restartPlan(t, Target{RebootRequired: true, RebootPkgs: []string{"libc6"}, RestartServices: []string{"ssh.service"}}, nil)
	r := byKind(plan, ActRestart)
	if len(r) != 1 || r[0].Title != "Redémarrer h1" || r[0].Command != "sudo reboot" {
		t.Fatalf("geste : %+v", r)
	}
	if s := strings.Join(r[0].Steps, "\n"); !strings.Contains(s, "demandé par libc6") || !strings.Contains(s, "ssh.service") {
		t.Errorf("étapes : %s", s)
	}
}

// Un geste du noyau finit par un redémarrage : il dit ce qu'il relance, sans second geste.
func TestRestartFoldsIntoKernel(t *testing.T) {
	plan := restartPlan(t, Target{RestartServices: []string{"nginx.service"}}, []PkgVuln{{VulnID: "K-1", Fixed: "6.12.57-1"}})
	if r := byKind(plan, ActRestart); len(r) != 0 {
		t.Errorf("second geste : %+v", r)
	}
	k := byKind(plan, ActKernel)
	if len(k) != 1 || !strings.Contains(strings.Join(k[0].Steps, "\n"), "relance aussi les services qui tournent avec une bibliothèque remplacée : nginx.service") || k[0].Restart == nil {
		t.Errorf("geste du noyau : %+v", k)
	}
}
