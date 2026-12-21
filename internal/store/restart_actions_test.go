package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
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
	if r[0].Command != "sudo systemctl restart nginx.service postgresql@15-main.service" { // @ n'est pas lu par le shell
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

// Une instance Incus ou un conteneur Proxmox se redémarre depuis son hôte : un « sudo reboot »
// lancé là où se lancent les autres commandes du plan redémarrerait l'hôte et ses instances.
func TestRestartGuestFromHost(t *testing.T) {
	incusVM := &report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "web", IncusProject: "p", InstanceType: report.InstanceVM}
	plan := restartPlan(t, Target{RebootRequired: true, Deploy: incusVM}, nil)
	if r := byKind(plan, ActRestart); len(r) != 1 || r[0].Command != incusTake("--project p web")+" && incus restart --project p web" ||
		!strings.Contains(strings.Join(r[0].Steps, "\n"), "depuis l'hôte") {
		t.Errorf("instance Incus : %+v", r)
	}
	plan = restartPlan(t, Target{RestartServices: []string{"nginx.service"}, Deploy: incusVM}, nil)
	if r := byKind(plan, ActRestart); len(r) != 1 || r[0].Command != incusTake("--project p web")+" && incus exec --project p web -- sh -c 'systemctl restart nginx.service'" {
		t.Errorf("services d'une instance Incus : %+v", r)
	}
	lxc := &report.Deploy{Runtime: report.RuntimeProxmox, Instance: "105", InstanceType: report.InstanceContainer}
	plan = restartPlan(t, Target{RebootRequired: true, Deploy: lxc}, nil)
	if r := byKind(plan, ActRestart); len(r) != 1 || r[0].Command != pctTake("105")+" && pct reboot 105" {
		t.Errorf("conteneur Proxmox : %+v", r)
	}
	plan = restartPlan(t, Target{RestartServices: []string{"nginx.service"}, Deploy: lxc}, nil)
	if r := byKind(plan, ActRestart); len(r) != 1 || r[0].Command != pctTake("105")+" && pct exec 105 -- sh -c 'systemctl restart nginx.service'" {
		t.Errorf("services d'un conteneur Proxmox : %+v", r)
	}
}

// Le noyau d'une VM Incus se met à jour et se redémarre depuis l'hôte ; un conteneur LXC tourne
// sur le noyau de l'hôte : pas de geste du noyau, ses paquets linux vont avec les autres.
func TestKernelOfGuest(t *testing.T) {
	fixed := []PkgVuln{{VulnID: "K-1", Fixed: "6.12.57-1"}}
	vm := &report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "web", InstanceType: report.InstanceVM}
	plan := restartPlan(t, Target{Deploy: vm}, fixed)
	k := byKind(plan, ActKernel)
	if len(k) != 1 || !strings.HasPrefix(k[0].Command, incusTake("web")+" && incus exec web -- sh -c ") ||
		!strings.Contains(strings.Join(k[0].Steps, "\n"), "depuis l'hôte (incus restart web)") {
		t.Fatalf("VM Incus : %+v", k)
	}
	plan = restartPlan(t, Target{RebootRequired: true, Deploy: vm}, fixed)
	if k := byKind(plan, ActKernel); len(k) != 1 || k[0].Command != incusTake("web")+" && incus restart web" {
		t.Errorf("VM Incus sur un noyau installé : %+v", k)
	}
	for _, d := range []*report.Deploy{
		{Runtime: report.RuntimeIncusHost, Instance: "web", InstanceType: report.InstanceContainer},
		{Runtime: report.RuntimeProxmox, Instance: "105", InstanceType: report.InstanceContainer},
	} {
		plan := restartPlan(t, Target{Deploy: d}, fixed)
		if k := byKind(plan, ActKernel); len(k) != 0 || len(plan.Kernels) != 0 {
			t.Errorf("%s : pas de geste du noyau dans un conteneur : %+v %+v", d.Runtime, k, plan.Kernels)
		}
		if h := byKind(plan, ActHost); len(h) != 1 || h[0].Fixes != 1 || strings.Contains(strings.Join(h[0].Steps, "\n"), "edémarr") {
			t.Errorf("%s : les paquets linux vont avec les autres, sans redémarrage : %+v", d.Runtime, h)
		}
	}
}

// snapName : le nom de l'instantané pris avant un geste aujourd'hui.
func snapName() string { return "avant-argonis-" + time.Now().Format(time.DateOnly) }

// incusTake, pctTake : la prise de l'instantané du jour, qui garde celui déjà pris.
func incusTake(on string) string {
	on += " " + snapName()
	return "{ incus snapshot show " + on + " >/dev/null 2>&1 || incus snapshot create " + on + "; }"
}

func pctTake(id string) string {
	return "{ pct listsnapshot " + id + " | grep -qw " + snapName() + " || pct snapshot " + id + " " + snapName() + "; }"
}

// Le geste d'une instance Incus ou d'un conteneur Proxmox commence par un instantané (en tête de
// la commande à copier, et en première étape) et finit par la façon d'y revenir, posée comme une
// condition et non comme une étape à suivre ; rien pour un hôte physique ni un conteneur Docker.
// Deux gestes de la même instance le même jour (paquets puis redémarrage, noyau puis
// redémarrage) gardent le premier instantané au lieu d'échouer sur un nom déjà pris.
func TestGuestGestureTakesASnapshotFirst(t *testing.T) {
	fixed := []PkgVuln{{VulnID: "K-1", Fixed: "6.12.57-1"}}
	for name, c := range map[string]struct {
		d                *report.Deploy
		take, back, drop string
	}{
		"conteneur Incus": {
			d:    &report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "web", IncusProject: "p", InstanceType: report.InstanceContainer},
			take: incusTake("--project p web"),
			back: "incus snapshot restore --project p web " + snapName(),
			drop: "incus snapshot delete --project p web " + snapName(),
		},
		"conteneur Proxmox": {
			d:    &report.Deploy{Runtime: report.RuntimeProxmox, Instance: "105", InstanceType: report.InstanceContainer},
			take: pctTake("105"),
			back: "pct rollback 105 " + snapName() + " --start 1",
			drop: "pct delsnapshot 105 " + snapName(),
		},
	} {
		plan := restartPlan(t, Target{Deploy: c.d, RestartServices: []string{"nginx.service"}}, fixed)
		if len(plan.Actions) < 2 {
			t.Fatalf("%s : %d geste(s), deux attendus sur la même instance", name, len(plan.Actions))
		}
		for _, a := range plan.Actions {
			first, last := a.Steps[0], a.Steps[len(a.Steps)-1]
			if !strings.HasSuffix(first, " : "+c.take) && !strings.Contains(first, " : "+c.take+" (") ||
				!strings.HasPrefix(last, "Seulement si le geste a mal tourné") ||
				!strings.Contains(last, c.back) || !strings.Contains(last, c.drop) ||
				!strings.HasPrefix(a.Command, c.take+" && ") {
				t.Errorf("%s, %s : étapes %q, commande %q", name, a.Kind, a.Steps, a.Command)
			}
		}
	}
	plan := restartPlan(t, Target{RestartServices: []string{"nginx.service"}}, fixed)
	for _, a := range plan.Actions {
		if strings.Contains(a.Command+strings.Join(a.Steps, "\n"), "snapshot") {
			t.Errorf("hôte physique, %s : %q %q", a.Kind, a.Steps, a.Command)
		}
	}
}
