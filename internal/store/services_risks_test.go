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
	// Pas de commande : passer à scram-sha-256 refuserait aussitôt les rôles sans mot de passe.
	if steps := strings.Join(pg.Steps, " "); pg.Command != "" || !strings.Contains(steps, "rolpassword IS NULL") {
		t.Errorf("trust : commande %q, étapes %s", pg.Command, steps)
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

// Redis local sans mot de passe : protected-mode remis dans le fichier et appliqué à chaud, sans
// redémarrage qui viderait un cache sans persistance.
func TestFixCommandRedis(t *testing.T) {
	h := &HostService{Name: "redis", Label: "Redis", Package: "redis-server", Ecosystem: "Debian:12", Listen: []string{"127.0.0.1:6380"}}
	rs := []ServiceRisk{{Code: services.RiskNoPassword, File: "/etc/redis/redis.conf", Line: 4}}
	want := "sudo sed -i -E -e '4s/^([[:space:]]*protected-mode[[:space:]]+)no/\\1yes/' /etc/redis/redis.conf && redis-cli -p 6380 CONFIG SET protected-mode yes"
	if got := fixCommand(h, rs, nil); got != want {
		t.Errorf("commande :\n got %s\nwant %s", got, want)
	}
}

// Une base de l'hôte ouverte sur une machine qui fait tourner des conteneurs : ils la joignent
// par le pont Docker, pas par 127.0.0.1. Pas de commande qui la lierait à l'adresse locale : le
// pare-feu, ouvert aux conteneurs, ou l'adresse du pont en plus.
func TestExposeWithContainers(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.SyncTargets(ctx, "app1", []Target{
		{ID: "app1/host", Kind: KindHost, Name: "app1", Source: "host:app1"},
		{ID: "app1/container:web", Kind: KindContainer, Name: "web", Image: "ghcr.io/me/web:1", State: "running"},
	}, ""))
	must(t, st.ReplaceServices(ctx, "app1/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}, Binaries: []string{"postgresql-15"}},
	}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 || plan.Actions[0].Kind != ActExpose {
		t.Fatalf("gestes : %v", titles(plan.Actions))
	}
	a := plan.Actions[0]
	steps := strings.Join(a.Steps, " | ")
	if a.Command != "" || !a.Urgent || a.Verify == "" {
		t.Errorf("commande %q (attendu aucune), urgent %v, vérification %q", a.Command, a.Urgent, a.Verify)
	}
	for _, w := range []string{"pont Docker (172.17.0.1, host.docker.internal)", "pas par 127.0.0.1", "sudo ufw allow from 172.16.0.0/12 to any port 5432 proto tcp", "docker network inspect"} {
		if !strings.Contains(steps, w) {
			t.Errorf("%q absent : %s", w, steps)
		}
	}
}

// Sous le chart Helm, les pods portent le nom du cluster, pas celui de la machine : aucune cible
// conteneur au nom de la machine. La machine dit elle-même qu'elle fait tourner k3s : pas de
// commande qui lierait la base à 127.0.0.1, les pods la perdraient.
func TestExposeEngineFromHost(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.SyncTargets(ctx, "k3s-a", []Target{{ID: "k3s-a/host", Kind: KindHost, Name: "k3s-a", Source: "host:k3s-a", ContainerEngine: services.EngineKube}}, ""))
	must(t, st.SyncTargets(ctx, "k3s", []Target{{ID: "k3s/pod:web", Kind: KindContainer, Name: "web", Image: "ghcr.io/me/web:1", State: "running"}}, ""))
	must(t, st.ReplaceServices(ctx, "k3s-a/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}, Binaries: []string{"postgresql-15"}},
	}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 {
		t.Fatalf("gestes : %v", titles(plan.Actions))
	}
	a := plan.Actions[0]
	if steps := strings.Join(a.Steps, " | "); a.Command != "" || !strings.Contains(steps, "le réseau des pods, pas par 127.0.0.1") {
		t.Errorf("commande %q ; étapes %s", a.Command, steps)
	}
	// Le moteur compte dans « rien n'a changé » : la machine qui n'en a plus retrouve la commande.
	must(t, st.SyncTargets(ctx, "k3s-a", []Target{{ID: "k3s-a/host", Kind: KindHost, Name: "k3s-a", Source: "host:k3s-a"}}, ""))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 || !strings.Contains(plan.Actions[0].Command, "ALTER SYSTEM SET listen_addresses") {
		t.Errorf("sans moteur : %v", plan.Actions)
	}
}

// Un geste « Protéger » ne dit « pas ouvert sur Internet » que s'il l'a lu : un service dont
// les processus n'ont pas pu être lus (état inconnu) a une exposition inconnue ; un service
// arrêté n'est pas ouvert tant qu'il ne redémarre pas.
func TestHardenUnknownExposure(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db3", []Pkg{
		{Ecosystem: "Debian:12", Name: "redis", Version: "5:7.0.15-1"},
		{Ecosystem: "Debian:12", Name: "mariadb", Version: "1:10.11.6-0"},
	}, ""))
	must(t, st.SyncTargets(ctx, "db3", []Target{{ID: "db3/host", Kind: KindHost, Name: "db3", Source: "host:db3"}}, ""))
	conf := "/etc/redis/redis.conf"
	must(t, st.ReplaceServices(ctx, "db3/host", []report.Service{
		{
			Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12", // État inconnu
			Binaries: []string{"redis-server"},
			Config:   &report.ServiceConfig{Files: []string{conf}, Risks: []report.ConfigLine{{Code: services.RiskNoPassword, File: conf, Line: 4}}},
		},
		{
			Name: "mariadb", Version: "10.11.6", Package: "mariadb-server", Source: "mariadb", Ecosystem: "Debian:12", State: services.StateStopped,
			Binaries: []string{"mariadb-server"},
			Config:   &report.ServiceConfig{Risks: []report.ConfigLine{{Code: services.RiskSkipGrants}}},
		},
	}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	byTitle := map[string]Action{}
	for _, a := range plan.Actions {
		byTitle[a.Title] = a
	}
	redis, ok := byTitle["Protéger Redis sur db3 (sans mot de passe)"]
	if !ok {
		t.Fatalf("gestes : %v", titles(plan.Actions))
	}
	steps := strings.Join(redis.Steps, " ")
	if strings.Contains(steps, "pas ouvert sur Internet") || !strings.Contains(steps, "exposition est inconnue") {
		t.Errorf("Redis d'état inconnu : %s", steps)
	}
	maria, ok := byTitle["Protéger MariaDB sur db3 (skip-grant-tables)"]
	if !ok {
		t.Fatalf("gestes : %v", titles(plan.Actions))
	}
	if steps := strings.Join(maria.Steps, " "); !strings.Contains(steps, "MariaDB est arrêté") {
		t.Errorf("MariaDB arrêtée : %s", steps)
	}
}
