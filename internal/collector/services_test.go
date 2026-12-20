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
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Vendor: true},
		{Name: "nginx", Version: "1.22.1", Package: "nginx"},
		{Name: "openssh", Version: "9.2", Package: "openssh-server"}, // pas de données de fin de support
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
	eol.asked = nil
	c.refreshEOL(ctx) // la source a échoué pour nginx : on redemande
	if len(eol.asked) == 0 {
		t.Error("un échec doit être redemandé")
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
