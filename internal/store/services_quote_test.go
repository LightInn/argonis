package store

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Sans la liste des binaires de la source (secondaire plus ancien), la commande du geste ne
// corrigerait pas forcément la faille : elle reste au geste de l'hôte.
func TestServiceWithoutBinaries(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:old", []Pkg{{Ecosystem: "Debian:12", Name: "nginx", Version: "1.22.1-9"}}, ""))
	must(t, st.SyncTargets(ctx, "old", []Target{{ID: "old/host", Kind: KindHost, Name: "old", Source: "host:old"}}, ""))
	must(t, st.ReplaceServices(ctx, "old/host", []report.Service{{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12", Listen: []string{"0.0.0.0:80"}}}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-NGINX", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "nginx", "1.22.1-9"}, []PkgVuln{{VulnID: "DEBIAN-NGINX", Fixed: "1.22.1-9+deb12u1"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 || plan.Actions[0].Kind != ActHost || plan.Actions[0].Fixes != 1 {
		t.Fatalf("gestes : %+v", plan.Actions)
	}
	hs, err := st.HostServices(ctx, "old/host")
	must(t, err)
	if len(hs) != 1 || !hs[0].Public || hs[0].Listening() {
		t.Errorf("service : %+v (écoute publique gardée ; état inconnu, donc pas « écoute »)", hs)
	}
	lp := ListeningPackages(map[string][]HostService{"x": {
		{Source: "redis", State: "running", Listen: []string{"127.0.0.1:6379"}},
		{Source: "nginx", State: "stopped"},
	}})
	if !lp["x"]["redis"] || lp["x"]["nginx"] {
		t.Errorf("paquets à l'écoute : %v", lp)
	}
}

// Une instance Incus : la commande passe dans sh -c '…' ; une apostrophe n'en sort pas.
func TestCommandQuoting(t *testing.T) {
	want := `apt-get update && apt-get install --only-upgrade -y nginx 'x'\''; reboot; '\'''`
	if got := packageUpgrade("Debian:12", []string{"nginx", "x'; reboot; '"}); got != want {
		t.Errorf("commande :\n got %s\nwant %s", got, want)
	}
	_, cmd := upgradeOn(&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "db"}, "db", "echo 'a'")
	if want := `incus exec db -- sh -c 'echo '\''a'\'''`; cmd != want {
		t.Errorf("incus :\n got %s\nwant %s", cmd, want)
	}
}

// Noms Incus étranges (instance locale, ou vérification d'ingestion contournée) : protégés ; sans
// instance, pas de « incus exec » vide mais la commande de la machine elle-même.
func TestIncusNamesQuoted(t *testing.T) {
	_, cmd := upgradeOn(&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "db;reboot", IncusProject: "p'x"}, "db", "apt upgrade")
	if want := `incus exec --project 'p'\''x' 'db;reboot' -- sh -c 'apt upgrade'`; cmd != want {
		t.Errorf("noms Incus :\n got %s\nwant %s", cmd, want)
	}
	_, cmd = upgradeOn(&report.Deploy{Runtime: report.RuntimeProxmox, Instance: "101;reboot"}, "ct", "apt upgrade")
	if want := `pct exec '101;reboot' -- sh -c 'apt upgrade'`; cmd != want {
		t.Errorf("Proxmox :\n got %s\nwant %s", cmd, want)
	}
	if _, cmd = upgradeOn(&report.Deploy{Runtime: report.RuntimeProxmox}, "ct", "apt upgrade"); cmd != "sudo apt upgrade" {
		t.Errorf("Proxmox sans numéro : %s", cmd)
	}
	if _, cmd = upgradeOn(&report.Deploy{Runtime: report.RuntimeIncusHost}, "db", "apt upgrade"); cmd != "sudo apt upgrade" {
		t.Errorf("sans instance : %s", cmd)
	}
	if _, cmd = upgradeOn(&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "web-1", IncusProject: "prod"}, "web-1", "apt upgrade"); cmd != "incus exec --project prod web-1 -- sh -c 'apt upgrade'" {
		t.Errorf("noms ordinaires : %s", cmd)
	}
}
