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

type fakeCPE struct {
	asked []string
	slow  bool
}

func (f *fakeCPE) Product(ctx context.Context, product string) ([]intel.CPEVuln, error) {
	f.asked = append(f.asked, product)
	if f.slow {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if product == "mongodb:mongodb" {
		return nil, errors.New("HTTP 403")
	}
	v := intel.CPEVuln{Ranges: []intel.CPERange{{StartIncl: "7.0.0", EndExcl: "7.0.14"}}}
	v.CVE, v.Score, v.Severity, v.Description = "CVE-2023-45145", 3.6, "LOW", "Redis : socket Unix accessible un instant."
	return []intel.CPEVuln{v}, nil
}

// Seuls les produits des serveurs qu'OSV ne couvre pas sont demandés ; un échec garde le
// produit en attente une heure et laisse les suivants au tour d'après.
func TestRefreshCPE(t *testing.T) {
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
		{Name: "mongodb", Version: "6.0.5", Package: "mongodb-org-server", Source: "mongodb-org", Ecosystem: "Debian:12", Vendor: true},
		{Name: "redis", Version: "7.0.11", State: "running", Listen: []string{"0.0.0.0:6379"}},
		{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12"}, // de la distribution : OSV
	}))
	api := &fakeCPE{}
	c := &Collector{Store: st, CPE: api}
	if w := c.refreshCPE(ctx); len(w) != 1 || !slices.Equal(api.asked, []string{"mongodb:mongodb"}) {
		t.Fatalf("premier tour : %v, demandés %v", w, api.asked)
	}
	api.asked = nil
	if w := c.refreshCPE(ctx); len(w) != 0 || !slices.Equal(api.asked, []string{"redis:redis"}) {
		t.Fatalf("second tour : %v, demandés %v (MongoDB attend une heure)", w, api.asked)
	}
	fs, err := st.Findings(ctx, store.FindingFilter{TargetID: "db1/host"})
	must(err)
	if len(fs) != 1 || fs[0].VulnID != "CVE-2023-45145" || fs[0].Fixed != "7.0.14" || !fs[0].Exposed {
		t.Fatalf("constats : %+v", fs)
	}
	api.asked = nil
	c.refreshCPE(ctx)
	if len(api.asked) != 0 {
		t.Errorf("relu avant un jour : %v", api.asked)
	}
	// Source coupée : rien n'est demandé.
	c.CPE = nil
	if w := c.refreshCPE(ctx); len(w) != 0 {
		t.Error(w)
	}
}

// Un NIST qui ne répond pas n'attend jamais plus que le budget du tour.
func TestRefreshCPEBudget(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.SyncTargets(ctx, "db1", []store.Target{{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceServices(ctx, "db1/host", []report.Service{{Name: "redis", Version: "7.0.11"}}); err != nil {
		t.Fatal(err)
	}
	old := CPEBudget
	CPEBudget = 20 * time.Millisecond
	t.Cleanup(func() { CPEBudget = old })
	c := &Collector{Store: st, CPE: &fakeCPE{slow: true}}
	start := time.Now()
	if w := c.refreshCPE(ctx); len(w) != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("%v en %s", w, time.Since(start))
	}
}
