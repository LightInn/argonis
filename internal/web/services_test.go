package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// La fiche d'une machine montre ses services : version, état, écoute publique, fin de support.
func TestHostServicesBlock(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "host:db1", []store.Pkg{{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}}, ""))
	must(st.SyncTargets(ctx, "db1", []store.Target{{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1"}}, ""))
	must(st.ReplaceServices(ctx, "db1/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}},
		{Name: "mongodb", Version: "5.0.20", Package: "mongodb-org-server", Source: "mongodb-org-server", Ecosystem: "Debian:12", State: "stopped", Vendor: true},
		{
			Name: "redis", State: "running", Exe: "/usr/local/bin/redis-server", Listen: []string{"127.0.0.1:6379"},
			Config: &report.ServiceConfig{Risks: []report.ConfigLine{{Code: "no_password", File: "/etc/redis/redis.conf", Line: 4}}},
		},
		{Name: "nginx", Version: "1.25.3", VersionFrom: "binary", State: "running", Exe: "/usr/local/sbin/nginx", Listen: []string{"[::]:443"}},
	}))
	must(st.ReplaceEOL(ctx, map[string][]store.EOLCycle{"mongodb": {{Cycle: "5.0", Ended: true, Latest: "5.0.29"}}}))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	code, body, _ := get(t, srv.Handler(), "GET", "/targets/db1%2Fhost", nil)
	if code != 200 {
		t.Fatalf("fiche %d", code)
	}
	for _, want := range []string{
		"Services de la machine", "PostgreSQL 15.4", "écoute en public : 5432", "MongoDB 5.0.20", "installé, arrêté", "branche 5.0 plus maintenue", "Migrer MongoDB 5.0",
		"3 sur 4 tournent", "2 ouverts sur Internet", "1 en fin de support",
		"Redis</dt>", "version inconnue (/usr/local/bin/redis-server)", "hors paquets, version lue dans le binaire",
		"sans mot de passe</span> <span class=\"muted\">(/etc/redis/redis.conf, ligne 4)", "1 mal réglé", "Protéger Redis sur db1 (sans mot de passe)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%q absent de la fiche", want)
		}
	}
	// Les gestes d'abord : à 375 px, les services repousseraient « À faire » d'un écran.
	if a, sv := strings.Index(body, `id="actions"`), strings.Index(body, "Services de la machine"); a < 0 || sv < a {
		t.Errorf("« À faire » (%d) doit venir avant les services (%d)", a, sv)
	}
}

// Sur une machine sans adresse publique, l'exposition n'est pas prouvée : la fiche (compte et
// ligne de chaque service) et la page des gestes disent « à vérifier », comme le geste « Vérifier
// si PostgreSQL est joignable d'Internet » ; jamais « ouvert sur Internet » ni « écoute en
// public ». Déclarée joignable (exposition:internet), la machine les retrouve.
func TestHostServicesPrivateToCheck(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "host:db1", []store.Pkg{{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}}, ""))
	must(st.SyncTargets(ctx, "db1", []store.Target{{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1", Addresses: []string{"10.0.0.5"}}}, ""))
	must(st.ReplaceServices(ctx, "db1/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}},
		{Name: "openssh", Version: "9.2", Package: "openssh-server", Source: "openssh", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:22"}},
	}))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	page := func(path string) string {
		t.Helper()
		code, body, _ := get(t, srv.Handler(), "GET", path, nil)
		if code != 200 {
			t.Fatalf("%s : %d", path, code)
		}
		return strings.ReplaceAll(body, "&#39;", "'")
	}
	fiche, gestes := page("/targets/db1%2Fhost"), page("/correctifs")
	for _, want := range []string{"Vérifier si PostgreSQL est joignable d'Internet", "2 écoutent sur toutes les interfaces (à vérifier)", "écoute sur toutes les interfaces (à vérifier) : 5432", "écoute sur toutes les interfaces (à vérifier) : 22"} {
		if !strings.Contains(fiche, want) {
			t.Errorf("fiche : %q absent", want)
		}
	}
	for _, body := range []string{fiche, gestes} {
		for _, bad := range []string{"ouvert sur Internet", "ouverts sur Internet", "ouverte sur Internet", "ouvertes sur Internet", "écoute en public"} {
			if strings.Contains(body, bad) {
				t.Errorf("%q alors que l'exposition est à vérifier", bad)
			}
		}
	}
	if !strings.Contains(gestes, "bases joignables d'Internet, à vérifier") {
		t.Error("page des gestes : le filtre ne dit pas « à vérifier »")
	}
	must(st.SetPlacement(ctx, []string{"db1/host"}, "", store.LabelInternet))
	fiche = page("/targets/db1%2Fhost")
	for _, want := range []string{"2 ouverts sur Internet", "écoute en public : 5432", "Fermer PostgreSQL à Internet"} {
		if !strings.Contains(fiche, want) {
			t.Errorf("déclarée joignable : %q absent", want)
		}
	}
}
