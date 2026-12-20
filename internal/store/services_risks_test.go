package store

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Réglages dangereux lus dans la configuration : une base ouverte les porte dans son geste
// « Fermer » (priorité maximale, en tête) ; une base locale a son geste « Protéger », haut mais
// pas urgent. Chaque réglage dit son fichier et sa ligne, rien de sa valeur.
func TestRiskGestures(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db2", []Pkg{
		{Ecosystem: "Debian:12", Name: "redis", Version: "5:7.0.15-1"},
		{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-0+deb12u1"},
		{Ecosystem: "Debian:12", Name: "mariadb", Version: "1:10.11.6-0"},
	}, ""))
	must(t, st.SyncTargets(ctx, "db2", []Target{{ID: "db2/host", Kind: KindHost, Name: "db2", Source: "host:db2"}}, ""))
	hba := "/etc/postgresql/15/main/pg_hba.conf"
	must(t, st.ReplaceServices(ctx, "db2/host", []report.Service{
		{
			Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12", State: "running",
			Listen: []string{"0.0.0.0:6379"}, Binaries: []string{"redis-server"},
			Config: &report.ServiceConfig{
				Files:  []string{"/etc/redis/redis.conf"},
				Listen: &report.ConfigLine{File: "/etc/redis/redis.conf", Line: 3},
				Risks:  []report.ConfigLine{{Code: services.RiskNoPassword, File: "/etc/redis/redis.conf", Line: 4}},
			},
		},
		{
			Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running",
			Listen: []string{"127.0.0.1:5432"}, Binaries: []string{"postgresql-15"},
			Config: &report.ServiceConfig{Files: []string{hba}, Risks: []report.ConfigLine{{Code: services.RiskTrustRemote, File: hba, Line: 17}, {Code: services.RiskTrustRemote, File: hba, Line: 18}}},
		},
		{
			Name: "mariadb", Version: "10.11.6", Package: "mariadb-server", Source: "mariadb", Ecosystem: "Debian:12", State: "running",
			Listen: []string{"127.0.0.1:3306"}, Binaries: []string{"mariadb-server"},
			Config: &report.ServiceConfig{Risks: []report.ConfigLine{{Code: services.RiskSkipGrants}}}, // ligne de commande
		},
	}))
	svcs, err := st.HostServices(ctx, "db2/host")
	must(t, err)
	var redis *HostService
	for i := range svcs {
		if h := &svcs[i]; h.Name == "redis" {
			redis = h
		}
	}
	if redis == nil || redis.Config == nil || len(redis.Risks()) != 1 || redis.Risks()[0].Basis != relevance.Detected || redis.Risks()[0].Where() != "/etc/redis/redis.conf, ligne 4" {
		t.Fatalf("configuration relue : %+v", redis)
	}

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 3 {
		t.Fatalf("gestes : %v", titles(plan.Actions))
	}
	open := plan.Actions[0]
	if open.Kind != ActExpose || open.Title != "Fermer Redis à Internet sur db2 (port 6379 ouvert, sans mot de passe)" || open.Priority != prioRiskOpen || !open.Urgent {
		t.Errorf("Redis ouvert : %+v", open)
	}
	steps := strings.Join(open.Steps, " | ")
	for _, w := range []string{"(réglé dans /etc/redis/redis.conf, ligne 3)", "Constaté dans la configuration (/etc/redis/redis.conf, ligne 4)", "protected-mode yes"} {
		if !strings.Contains(steps, w) {
			t.Errorf("%q absent : %s", w, steps)
		}
	}
	if len(open.Service.Risks) != 1 || open.Service.Risks[0].Code != services.RiskNoPassword {
		t.Errorf("risques du service : %+v", open.Service)
	}

	// Les deux bases locales : « Protéger », pas urgentes, MariaDB (skip-grant-tables) d'abord.
	maria, pg := plan.Actions[1], plan.Actions[2]
	if maria.Kind != ActHarden || maria.Title != "Protéger MariaDB sur db2 (skip-grant-tables)" || maria.Urgent || maria.Priority != prioSkipGrants {
		t.Errorf("MariaDB : %+v", maria)
	}
	if maria.Command != "" || !strings.Contains(strings.Join(maria.Steps, " "), "ligne de commande du processus") {
		t.Errorf("MariaDB, réglage de la ligne de commande : pas de commande ; %q %v", maria.Command, maria.Steps)
	}
	if pg.Kind != ActHarden || pg.Title != "Protéger PostgreSQL sur db2 (trust pour le réseau)" || pg.Priority != prioHarden {
		t.Errorf("PostgreSQL : %+v", pg)
	}
	want := "sudo sed -i -E -e '17s/[[:space:]]trust([[:space:]]|$)/ scram-sha-256\\1/' -e '18s/[[:space:]]trust([[:space:]]|$)/ scram-sha-256\\1/' " + hba +
		" && sudo -u postgres psql -c 'SELECT pg_reload_conf()'"
	if pg.Command != want {
		t.Errorf("commande :\n got %s\nwant %s", pg.Command, want)
	}
	if !strings.Contains(pg.Verify, "pg_hba_file_rules") {
		t.Errorf("vérification : %q", pg.Verify)
	}
	if !strings.Contains(strings.Join(pg.Steps, " "), "n'est pas ouvert sur Internet") {
		t.Errorf("étapes : %v", pg.Steps)
	}

	// La configuration compte dans « rien n'a changé » : retirer le risque réécrit les services.
	must(t, st.ReplaceServices(ctx, "db2/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"127.0.0.1:5432"}, Binaries: []string{"postgresql-15"}},
	}))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 0 {
		t.Errorf("réglage corrigé : %v", titles(plan.Actions))
	}
}
