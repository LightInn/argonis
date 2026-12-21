package collector

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

type fakeEOL struct{ asked []string }

func (f *fakeEOL) Cycles(_ context.Context, product string) ([]intel.EOLCycle, error) {
	f.asked = append(f.asked, product)
	if product == "nginx" {
		return nil, errors.New("HTTP 503")
	}
	return []intel.EOLCycle{{Cycle: "15", Latest: "15.9", EOL: time.Date(2027, 11, 11, 0, 0, 0, 0, time.UTC)}}, nil
}

// Les systèmes de l'inventaire (Debian, Ubuntu, Alpine) sont demandés aussi, avec leur support
// étendu, même sans aucun service.
func TestRefreshEOLDistros(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "host:old", []store.Pkg{{Ecosystem: "Debian:11", Name: "openssl", Version: "1.1.1w-0+deb11u1"}}, ""))
	must(st.ReplacePackages(ctx, "image:alp", []store.Pkg{{Ecosystem: "Alpine:v3.18", Name: "musl", Version: "1.2.4-r2"}}, ""))
	must(st.SyncTargets(ctx, "old", []store.Target{{ID: "old/host", Kind: store.KindHost, Name: "old", Source: "host:old"}}, ""))
	eol := &distroEOL{}
	c := &Collector{Store: st, EOL: eol}
	if w := c.refreshEOL(ctx); len(w) != 0 {
		t.Fatalf("avertissements : %v", w)
	}
	if !slices.Equal(eol.asked, []string{"alpine", "debian"}) {
		t.Errorf("produits demandés : %v", eol.asked)
	}
	eol.asked = nil
	c.refreshEOL(ctx)
	if len(eol.asked) != 0 {
		t.Errorf("relu sans raison : %v", eol.asked)
	}
}

type distroEOL struct{ asked []string }

func (f *distroEOL) Cycles(_ context.Context, product string) ([]intel.EOLCycle, error) {
	f.asked = append(f.asked, product)
	return []intel.EOLCycle{{Cycle: "11", EOL: time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC), Extended: time.Date(2031, 6, 30, 0, 0, 0, 0, time.UTC)}}, nil
}

// Seuls les produits présents sur les machines sont demandés ; un produit en échec n'empêche
// pas les autres et se redemande au tour suivant ; la source coupée oublie tout.
func TestRefreshEOL(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.SyncTargets(ctx, "db1", []store.Target{{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1"}}, ""))
	must(st.ReplaceServices(ctx, "db1/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", Vendor: true},
		{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12"},
		{Name: "openssh", Version: "9.2", Package: "openssh-server", Source: "openssh", Ecosystem: "Debian:12"}, // pas de données de fin de support
	}))
	eol := &fakeEOL{}
	c := &Collector{Store: st, EOL: eol}
	if w := c.refreshEOL(ctx); len(w) != 1 {
		t.Fatalf("avertissements : %v", w)
	}
	if !slices.Equal(eol.asked, []string{"nginx", "postgresql"}) {
		t.Errorf("produits demandés : %v", eol.asked)
	}
	hs, err := st.HostServices(ctx, "db1/host")
	must(err)
	if hs[0].Name != "postgresql" || hs[0].Latest != "15.9" || !hs[0].Behind() {
		t.Errorf("PostgreSQL : %+v", hs[0])
	}
	// Après un échec, une heure d'attente : pas de nouvel essai au tour suivant.
	eol.asked = nil
	c.refreshEOL(ctx)
	if len(eol.asked) != 0 {
		t.Errorf("redemandé avant l'heure : %v", eol.asked)
	}
	// L'heure passée, l'échec est redemandé.
	c.eolRetry = time.Time{}
	c.refreshEOL(ctx)
	if len(eol.asked) == 0 {
		t.Error("un échec doit être redemandé après l'attente")
	}
	c.EOL = nil
	if w := c.refreshEOL(ctx); w != nil {
		t.Fatal(w)
	}
	hs, _ = st.HostServices(ctx, "db1/host")
	if hs[0].Latest != "" || hs[0].Known {
		t.Errorf("source coupée : %+v", hs[0])
	}
}

// Un produit nouvellement vu est lu tout de suite, sans attendre l'expiration du cache ; une
// source muette est abandonnée au bout d'EOLBudget, pour tous les produits ensemble.
func TestRefreshEOLNewProduct(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pg := report.Service{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12"}
	must(st.SyncTargets(ctx, "db1", []store.Target{{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1"}}, ""))
	must(st.ReplaceServices(ctx, "db1/host", []report.Service{pg}))
	eol := &fakeEOL{}
	c := &Collector{Store: st, EOL: eol}
	c.refreshEOL(ctx)
	must(st.ReplaceServices(ctx, "db1/host", []report.Service{
		pg,
		{Name: "mongodb", Version: "7.0.5", Package: "mongodb-org-server", Source: "mongodb-org-server", Ecosystem: "Debian:12"},
	}))
	eol.asked = nil
	c.refreshEOL(ctx)
	if !slices.Contains(eol.asked, "mongodb") {
		t.Errorf("MongoDB nouvellement vu non lu : %v", eol.asked)
	}
	eol.asked = nil
	c.refreshEOL(ctx)
	if len(eol.asked) != 0 {
		t.Errorf("relu sans raison : %v", eol.asked)
	}

	old := EOLBudget
	EOLBudget = 50 * time.Millisecond
	defer func() { EOLBudget = old }()
	c.EOL = slowEOL{}
	must(st.ReplaceServices(ctx, "db1/host", []report.Service{
		pg,
		{Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12"},
		{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12"},
	}))
	start := time.Now()
	if w := c.refreshEOL(ctx); len(w) != 1 || time.Since(start) > time.Second || c.eolRetry.IsZero() {
		t.Errorf("source muette : %v en %s", w, time.Since(start))
	}
}

// slowEOL : une source qui ne répond jamais (pare-feu qui ignore les paquets).
type slowEOL struct{}

func (slowEOL) Cycles(ctx context.Context, _ string) ([]intel.EOLCycle, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
