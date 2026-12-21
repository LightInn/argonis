package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Une machine db1 avec un PostgreSQL 15 du dépôt PGDG qui écoute en public et un MongoDB 5.0
// (fin de support), plus un paquet système ordinaire.
func seedServices(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db1", []Pkg{
		{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1.pgdg120+1"},
		{Ecosystem: "Debian:12", Name: "mongodb-org-server", Version: "5.0.20"},
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"},
	}, ""))
	must(t, st.SyncTargets(ctx, "db1", []Target{{ID: "db1/host", Kind: KindHost, Name: "db1", Source: "host:db1"}}, ""))
	must(t, st.ReplaceServices(ctx, "db1/host", []report.Service{
		{
			Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432", "[::]:5432"}, Vendor: true,
			Binaries: []string{"libpq5", "postgresql-15", "postgresql-client-15"},
		},
		{
			Name: "mongodb", Version: "5.0.20", Package: "mongodb-org-server", Source: "mongodb-org-server", Ecosystem: "Debian:12", State: "running", Listen: []string{"127.0.0.1:27017"}, Vendor: true,
			Binaries: []string{"mongodb-org-server"},
		},
		{Name: "inconnu", Version: "1"},
	}))
	for _, v := range []Vuln{{ID: "DEBIAN-PG", Severity: "HIGH", Score: 7.5}, {ID: "DEBIAN-SSL", Severity: "HIGH", Score: 7.5}} {
		must(t, st.UpsertVuln(ctx, v))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "postgresql-15", "15.4-1.pgdg120+1"}, []PkgVuln{{VulnID: "DEBIAN-PG", Fixed: "15.5-0+deb12u1"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-SSL", Fixed: "3.0.2"}}))
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{
		"postgresql": {{Cycle: "15", EOL: time.Date(2027, 11, 11, 0, 0, 0, 0, time.UTC), Latest: "15.9"}, {Cycle: "12", Ended: true, Latest: "12.22"}},
		"mongodb":    {{Cycle: "5.0", EOL: time.Date(2024, 10, 31, 0, 0, 0, 0, time.UTC), Latest: "5.0.29"}},
	}))
	return st
}

func TestServiceExposure(t *testing.T) {
	ctx := context.Background()
	st := seedServices(t)
	fs, err := st.Findings(ctx, FindingFilter{TargetID: "db1/host"})
	must(t, err)
	got := map[string]Finding{}
	for _, f := range fs {
		got[f.Package] = f
	}
	pg, ssl := got["postgresql-15"], got["openssl"]
	if !pg.Exposed || ssl.Exposed {
		t.Fatalf("exposition : postgresql %v, openssl %v (seuls les paquets du service public sont exposés)", pg.Exposed, ssl.Exposed)
	}
	if pg.Priority <= ssl.Priority {
		t.Errorf("priorité : postgresql exposé %d, openssl %d", pg.Priority, ssl.Priority)
	}
	hs, err := st.HostServices(ctx, "db1/host")
	must(t, err)
	if len(hs) != 2 {
		t.Fatalf("services : %+v (un produit inconnu est ignoré)", hs)
	}
	for _, h := range hs {
		switch h.Name {
		case "postgresql":
			if !h.Public || h.Branch != "15" || h.Latest != "15.9" || h.Ended || !h.Behind() || strings.Join(h.Ports(), ",") != "5432" {
				t.Errorf("PostgreSQL : %+v", h)
			}
		case "mongodb":
			if h.Public || h.Branch != "5.0" || !h.Ended || h.Label != "MongoDB" {
				t.Errorf("MongoDB : %+v", h)
			}
		}
	}
}

func TestServiceActions(t *testing.T) {
	ctx := context.Background()
	st := seedServices(t)
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	by := map[string]Action{}
	for _, a := range plan.Actions {
		by[a.Title] = a
	}
	host, ok := by["Mettre à jour les paquets système de db1"]
	if !ok || host.Fixes != 1 || host.Vulns[0] != "DEBIAN-SSL" {
		t.Errorf("geste de l'hôte : %+v (les paquets des services n'y sont plus)", keys(by))
	}
	pg, ok := by["Mettre à jour PostgreSQL 15.4 → 15.9 sur db1"]
	if !ok {
		t.Fatalf("geste PostgreSQL manquant : %v", keys(by))
	}
	if pg.Kind != ActService || pg.Fixes != 1 || pg.Service == nil || !pg.Service.Public || pg.Service.Migrate || pg.Project != "db1" ||
		pg.Command != "sudo apt-get update && sudo apt-get install --only-upgrade -y libpq5 postgresql-15 postgresql-client-15" {
		t.Errorf("geste PostgreSQL : %+v / %+v", pg, pg.Service)
	}
	if strings.Contains(strings.Join(pg.Steps, " "), "port 5432") {
		t.Errorf("étapes PostgreSQL : l'exposition a son propre geste : %v", pg.Steps)
	}
	// Base ouverte sur Internet, puis base en fin de support : en tête, urgentes.
	open, ok := by["Fermer PostgreSQL à Internet sur db1 (port 5432 ouvert)"]
	if !ok || open.Kind != ActExpose || !open.Urgent || open.Priority != prioExposed || open.Service == nil || !open.Service.Public {
		t.Fatalf("geste d'exposition : %+v (%v)", open, keys(by))
	}
	if want := "sudo -u postgres psql -c \"ALTER SYSTEM SET listen_addresses = 'localhost'\" && sudo systemctl restart postgresql"; open.Command != want {
		t.Errorf("commande :\n got %s\nwant %s", open.Command, want)
	}
	if open.Verify != "ss -ltn 'sport = :5432'" || !strings.Contains(strings.Join(open.Steps, " "), "0.0.0.0:5432") {
		t.Errorf("vérification : %q, étapes %v", open.Verify, open.Steps)
	}
	if plan.Actions[0].ID != open.ID || !strings.HasPrefix(plan.Actions[1].Title, "Migrer MongoDB") {
		t.Errorf("ordre : %q, %q", plan.Actions[0].Title, plan.Actions[1].Title)
	}
	mongo, ok := by["Migrer MongoDB 5.0 (plus maintenu depuis oct. 2024) sur db1"]
	if !ok {
		t.Fatalf("geste MongoDB manquant : %v", keys(by))
	}
	if mongo.Fixes != 0 || mongo.Command != "sh -c 'umask 077 && mongodump --archive=mongodb-5.0-$(date +%F).gz --gzip'" || !mongo.Urgent || mongo.Priority != prioEnded ||
		mongo.Verify != "mongosh --quiet --eval 'db.version()'" || !mongo.Service.Migrate || len(mongo.Targets) != 1 || mongo.Targets[0].ID != "db1/host" {
		t.Errorf("geste MongoDB : %+v", mongo)
	}
	if !strings.Contains(strings.Join(mongo.Steps, " "), "mongodump") {
		t.Errorf("étapes MongoDB : %v", mongo.Steps)
	}
	// Filtre par cible : les gestes des services en font partie.
	p2, err := st.Actions(ctx, "", "db1/host")
	must(t, err)
	if len(p2.Actions) != 4 {
		t.Errorf("gestes de db1 : %d", len(p2.Actions))
	}

	// Source des fins de support coupée : plus de geste MongoDB, PostgreSQL monte au correctif connu.
	must(t, st.ClearEOL(ctx))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	titles := []string{}
	for _, a := range plan.Actions {
		titles = append(titles, a.Title)
	}
	if strings.Contains(strings.Join(titles, "|"), "MongoDB") || !strings.Contains(strings.Join(titles, "|"), "Mettre à jour PostgreSQL 15.4 → 15.5 sur db1") {
		t.Errorf("sans fins de support : %v", titles)
	}
}

// Paquet de la distribution : la fin de support amont n'est qu'une information, aucune
// migration n'est proposée sans faille ; la mise à jour d'un correctif de la distribution qui
// garde la version amont a quand même sa commande.
func TestServiceDistroPackage(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:web", []Pkg{
		{Ecosystem: "Debian:12", Name: "nginx", Version: "1.22.1-9"},
		{Ecosystem: "Debian:12", Name: "postgresql-13", Version: "13.16-0+deb11u1"},
	}, ""))
	must(t, st.SyncTargets(ctx, "web", []Target{{ID: "web/host", Kind: KindHost, Name: "web", Source: "host:web"}}, ""))
	must(t, st.ReplaceServices(ctx, "web/host", []report.Service{
		{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:443"}, Binaries: []string{"nginx", "nginx-common"}},
		{Name: "postgresql", Version: "13.16", Package: "postgresql-13", Source: "postgresql-13", Ecosystem: "Debian:12", State: "stopped", Binaries: []string{"postgresql-13"}},
	}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-NGINX", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "nginx", "1.22.1-9"}, []PkgVuln{{VulnID: "DEBIAN-NGINX", Fixed: "1.22.1-9+deb12u1"}}))
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{
		"nginx":      {{Cycle: "1.22", Ended: true, Latest: "1.22.1"}},
		"postgresql": {{Cycle: "13", EOL: time.Date(2025, 11, 13, 0, 0, 0, 0, time.UTC), Latest: "13.22"}},
	}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 {
		t.Fatalf("gestes : %+v", plan.Actions)
	}
	a := plan.Actions[0]
	if a.Title != "Mettre à jour nginx 1.22.1 sur web" || a.Command != "sudo apt-get update && sudo apt-get install --only-upgrade -y nginx nginx-common" || a.Service.Migrate {
		t.Errorf("geste nginx : %+v", a)
	}
	if !strings.Contains(strings.Join(a.Steps, " "), "la distribution peut encore la corriger") {
		t.Errorf("étapes nginx : %v", a.Steps)
	}
}

// Les alertes rangent chaque constat sous son geste : la clé doit être celle du plan, y
// compris pour un paquet de service (qui quitte le geste de l'hôte), et le geste le corriger.
func TestGestureKeysMatchThePlan(t *testing.T) {
	ctx := context.Background()
	st := seedServices(t)
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	by := map[string]*Action{}
	for i := range plan.Actions {
		by[plan.Actions[i].ID] = &plan.Actions[i]
	}
	key, err := st.GestureKeys(ctx)
	must(t, err)
	fs, err := st.Findings(ctx, FindingFilter{})
	must(t, err)
	seen := map[string]bool{}
	for i := range fs {
		f := &fs[i]
		a := by[key(f)]
		if a == nil || !a.Corrects(f.VulnID) {
			t.Errorf("%s sur %s : geste %q absent du plan ou qui ne la corrige pas", f.VulnID, f.TargetID, key(f))
			continue
		}
		seen[a.Kind] = true
	}
	if !seen[ActService] || !seen[ActHost] {
		t.Errorf("gestes vus : %v", seen)
	}
}
