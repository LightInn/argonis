package collector

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

type fakeDistro struct {
	calls int
	asked []string
	fail  bool
	wait  bool // attend la fin du délai
}

func (f *fakeDistro) Statuses(ctx context.Context, ecos []string) ([]intel.DistroStatus, error) {
	f.calls++
	f.asked = ecos
	if f.wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.fail {
		return nil, errors.New("HTTP 503")
	}
	return []intel.DistroStatus{{Ecosystem: "Debian:13", Source: "binutils", CVE: "CVE-2025-1000", Status: intel.DistroIgnored, Note: "Minor issue"}}, nil
}

// Lu une fois par jour, seulement avec un inventaire Debian ; un échec attend une heure ; une
// source muette est abandonnée au bout de DistroBudget ; la source coupée oublie tout.
func TestRefreshDistro(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	f := &fakeDistro{}
	c := &Collector{Store: st, Distro: f}
	if w := c.refreshDistro(ctx); w != nil || f.calls != 0 {
		t.Fatalf("sans paquet Debian : %v, %d appels", w, f.calls)
	}
	must(st.ReplacePackages(ctx, "host:x", []store.Pkg{{Ecosystem: "Debian:13", Name: "binutils", Version: "2.44-3"}}, ""))
	if w := c.refreshDistro(ctx); w != nil || f.calls != 1 || len(f.asked) != 1 || f.asked[0] != "Debian:13" {
		t.Fatalf("premier passage : %v, %d appels, %v", w, f.calls, f.asked)
	}
	feeds, _ := st.Feeds(ctx)
	if feeds[store.FeedDebian].Count != 1 {
		t.Errorf("source : %+v", feeds[store.FeedDebian])
	}
	c.refreshDistro(ctx)
	if f.calls != 1 {
		t.Error("relu avant un jour")
	}
	// Source muette : abandonnée au bout du délai, puis une heure d'attente.
	must(st.FeedError(ctx, store.FeedDebian, "forcer la relecture"))
	old := DistroBudget
	DistroBudget = 50 * time.Millisecond
	t.Cleanup(func() { DistroBudget = old })
	f.wait = true
	if w := c.refreshDistro(ctx); len(w) != 1 {
		t.Fatalf("délai : %v", w)
	}
	f.wait = false
	c.refreshDistro(ctx)
	if f.calls != 2 {
		t.Errorf("redemandé avant l'heure : %d appels", f.calls)
	}
	c.Distro = nil
	if w := c.refreshDistro(ctx); w != nil {
		t.Fatal(w)
	}
	if feeds, _ := st.Feeds(ctx); feeds[store.FeedDebian].Name != "" {
		t.Error("source coupée : décisions gardées")
	}
}
