package store

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// exposeSeed : une machine (adresses données) avec PostgreSQL sur 0.0.0.0, vulnérable, et un
// conteneur Redis publié sur 0.0.0.0.
func exposeSeed(t *testing.T, addrs []string) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db1", []Pkg{{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}}, ""))
	must(t, st.SyncTargets(ctx, "db1", []Target{
		{ID: "db1/host", Kind: KindHost, Name: "db1", Source: "host:db1", Addresses: addrs},
		{ID: "db1/container:cache", Kind: KindContainer, Name: "cache", Image: "redis:7.2", State: "running", PublicPorts: []string{"0.0.0.0:6379->6379/tcp"}},
	}, ""))
	must(t, st.ReplaceServices(ctx, "db1/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}, Binaries: []string{"postgresql-15"}},
	}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "PG-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "postgresql-15", "15.4-1"}, []PkgVuln{{VulnID: "PG-1", Fixed: "15.5-1"}}))
	return st
}

// exposeState : les gestes « expose » (titre → à vérifier, urgent) et l'exposition du constat PG-1.
func exposeState(t *testing.T, st *Store) (map[string][2]bool, bool) {
	t.Helper()
	ctx := context.Background()
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	got := map[string][2]bool{}
	for _, a := range plan.Actions {
		if a.Kind == ActExpose {
			got[a.Targets[0].Name] = [2]bool{a.ToCheck, a.Urgent}
			if want := map[bool]string{true: ReachCheck, false: ReachInternet}[a.ToCheck]; a.Service == nil || a.Service.Reach != want {
				t.Errorf("%s : joignabilité du service %+v, attendu %q", a.Title, a.Service, want)
			}
			if a.ToCheck && (a.Command != "" || !strings.HasPrefix(a.Title, "Vérifier si ") || a.Priority >= 70) {
				t.Errorf("à vérifier : commande %q, titre %q, priorité %d", a.Command, a.Title, a.Priority)
			}
		}
	}
	fs, err := st.Findings(ctx, FindingFilter{})
	must(t, err)
	exposed := false
	for _, f := range fs {
		if f.VulnID == "PG-1" {
			exposed = f.Exposed
		}
	}
	return got, exposed
}

// Sans adresse connue (secondaire plus ancien) ou avec une adresse publique, l'adresse d'écoute
// fait foi : « Fermer », urgent, constat exposé.
func TestExposureGuessed(t *testing.T) {
	for _, addrs := range [][]string{nil, {"10.0.0.5", "203.0.113.7"}, {"192.168.1.2", "2001:db8:1::5"}} {
		got, exposed := exposeState(t, exposeSeed(t, addrs))
		if got["db1"] != [2]bool{false, true} || got["cache"] != [2]bool{false, true} || !exposed {
			t.Errorf("%v : gestes %v, exposé %v", addrs, got, exposed)
		}
	}
}

// Aucune adresse publique (pont privé, NAT, Tailscale) : « Vérifier », pas urgent, et le
// constat du service n'est pas exposé (exposition non prouvée). exposition:internet rend le
// geste urgent et le constat exposé.
func TestExposurePrivate(t *testing.T) {
	ctx := context.Background()
	st := exposeSeed(t, []string{"10.0.0.5", "172.17.0.1", "100.101.102.103", "fd77:61b6::1"})
	got, exposed := exposeState(t, st)
	if got["db1"] != [2]bool{true, false} || got["cache"] != [2]bool{true, false} || exposed {
		t.Fatalf("gestes %v, exposé %v", got, exposed)
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.ToCheck && a.Targets[0].Name == "db1" {
			steps := strings.Join(a.Steps, " | ")
			for _, w := range []string{"10.0.0.5, 172.17.0.1, 100.101.102.103, fd77:61b6::1", "exposition:interne=node:db1", "exposition:internet"} {
				if !strings.Contains(steps, w) {
					t.Errorf("%q absent : %s", w, steps)
				}
			}
		}
	}
	view, err := st.HostServicesView(ctx, "db1/host")
	must(t, err)
	if len(view.List) != 1 || !view.List[0].Public || !view.List[0].Unsure {
		t.Errorf("service : %+v", view.List)
	}

	// Déclaré joignable (adresse publique 1:1 d'un hébergeur, invisible sur la machine).
	must(t, st.SetPlacement(ctx, []string{"db1/host"}, "", LabelInternet))
	got, exposed = exposeState(t, st)
	if got["db1"] != [2]bool{false, true} || got["cache"] != [2]bool{false, true} || !exposed {
		t.Errorf("exposition:internet : gestes %v, exposé %v", got, exposed)
	}
}

// exposition:interne masque tout, même avec une adresse publique : par la machine pour ses
// conteneurs, par une règle, ou sur la cible seule.
func TestExposureInternal(t *testing.T) {
	ctx := context.Background()
	st := exposeSeed(t, []string{"203.0.113.7"})
	must(t, st.SetPlacement(ctx, []string{"db1/host"}, "", LabelInternal))
	if got, exposed := exposeState(t, st); len(got) != 0 || exposed {
		t.Errorf("machine déclarée interne : gestes %v, exposé %v", got, exposed)
	}
	// Le conteneur a sa propre déclaration : elle l'emporte sur celle de la machine.
	must(t, st.SetPlacement(ctx, []string{"db1/container:cache"}, "", LabelInternet))
	if got, _ := exposeState(t, st); got["cache"] != [2]bool{false, true} || len(got) != 1 {
		t.Errorf("conteneur déclaré joignable : %v", got)
	}
	// Par une règle d'étiquettes, sans rien à la main.
	must(t, st.SetPlacement(ctx, []string{"db1/host", "db1/container:cache"}, "", ""))
	must(t, st.SetFleetRules(ctx, "", LabelInternal+"=node:db1"))
	if got, exposed := exposeState(t, st); len(got) != 0 || exposed {
		t.Errorf("règle exposition:interne=node:db1 : gestes %v, exposé %v", got, exposed)
	}
}

// Sur un cloud à NAT 1:1 (AWS, GCP…), seule l'adresse privée du VPC est sur la machine.
// Machine reconnue : rien n'est rétrogradé. Non reconnue : le geste de la base et l'exposition
// des failles de ses services changent ; un conteneur web qui publie 443 et porte une faille exploitée sans correctif garde son
// geste urgent « Réduire l'exposition » et son constat exposé.
func TestExposureNATCloud(t *testing.T) {
	ctx := context.Background()
	for _, cloud := range []string{"", services.CloudAWS} {
		st := exposeSeed(t, []string{"172.31.5.10", "172.17.0.1"})
		must(t, st.ReplacePackages(ctx, "image:web", []Pkg{{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1"}}, ""))
		must(t, st.SyncTargets(ctx, "db1", []Target{
			{ID: "db1/host", Kind: KindHost, Name: "db1", Source: "host:db1", Addresses: []string{"172.31.5.10", "172.17.0.1"}, Cloud: cloud},
			{ID: "db1/container:cache", Kind: KindContainer, Name: "cache", Image: "redis:7.2", State: "running", PublicPorts: []string{"0.0.0.0:6379->6379/tcp"}},
			{
				ID: "db1/container:web", Kind: KindContainer, Name: "shop-web-1", Image: "shop-web:1", Source: "image:web", State: "running", Own: true,
				PublicPorts: []string{"0.0.0.0:443->443/tcp"}, Deploy: &report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerCompose, ComposeProject: "shop", Service: "web"},
			},
		}, ""))
		must(t, st.UpsertVuln(ctx, Vuln{ID: "SSL-KEV", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-9"}}))
		must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "libssl3", "3.0.11-1"}, []PkgVuln{{VulnID: "SSL-KEV"}}))
		must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-9"}}))

		got, exposed := exposeState(t, st)
		check := cloud == ""
		if got["db1"] != [2]bool{check, !check} || exposed == check {
			t.Errorf("cloud %q : gestes %v, exposé %v", cloud, got, exposed)
		}
		plan, err := st.Actions(ctx, "", "")
		must(t, err)
		mitigate := false
		for _, a := range plan.Actions {
			mitigate = mitigate || (a.Kind == ActMitigate && a.Urgent && a.Targets[0].Name == "shop-web-1")
		}
		fs, err := st.Findings(ctx, FindingFilter{})
		must(t, err)
		for _, f := range fs {
			if f.VulnID == "SSL-KEV" && f.TargetName == "shop-web-1" && (!f.Exposed || f.Priority < 70) {
				t.Errorf("cloud %q : SSL-KEV exposé %v, priorité %d", cloud, f.Exposed, f.Priority)
			}
		}
		if !mitigate {
			t.Errorf("cloud %q : pas de geste urgent « Réduire l'exposition » pour shop-web-1 : %v", cloud, titles(plan.Actions))
		}
	}
}

// Une exposition à vérifier (aucune adresse publique) ne donne pas le bonus d'exposition : la
// faille exploitée d'une base qui écoute sur toutes les interfaces reste « haute », sans alerte
// urgente. Déclarée joignable (exposition:internet), elle le reprend et devient urgente.
func TestExposurePrivateNoBonus(t *testing.T) {
	ctx := context.Background()
	st := exposeSeed(t, []string{"10.0.0.5", "172.17.0.1"})
	must(t, st.UpsertVuln(ctx, Vuln{ID: "PG-KEV", Severity: "CRITICAL", Score: 9, CVEs: []string{"CVE-2026-7"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "postgresql-15", "15.4-1"}, []PkgVuln{{VulnID: "PG-KEV", Fixed: "15.5-1"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-7"}}))
	pg := func() Finding {
		fs, err := st.Findings(ctx, FindingFilter{})
		must(t, err)
		for _, f := range fs {
			if f.VulnID == "PG-KEV" {
				return f
			}
		}
		t.Fatal("PG-KEV absent")
		return Finding{}
	}
	if f := pg(); f.Exposed || f.Priority != 66 || f.Level() != PriorityHigh {
		t.Errorf("à vérifier : exposé %v, priorité %d (%s)", f.Exposed, f.Priority, f.Level())
	}
	must(t, st.SetPlacement(ctx, []string{"db1/host"}, "", LabelInternet))
	if f := pg(); !f.Exposed || f.Priority != 76 || f.Level() != PriorityUrgent {
		t.Errorf("exposition:internet : exposé %v, priorité %d (%s)", f.Exposed, f.Priority, f.Level())
	}
}
