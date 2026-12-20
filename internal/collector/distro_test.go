package collector

import (
	"context"
	"errors"
	"fmt"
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

type fakeUbuntu struct {
	asked []string
	fail  string // CVE en échec
}

func (f *fakeUbuntu) Status(_ context.Context, cve string, ecos []string) ([]intel.DistroStatus, error) {
	f.asked = append(f.asked, cve)
	if cve == f.fail {
		return nil, errors.New("HTTP 429")
	}
	return []intel.DistroStatus{{Ecosystem: ecos[0], Source: "openssh", CVE: cve, Status: intel.DistroIgnored}}, nil
}

// Seules les CVE sans correctif des paquets Ubuntu sont lues, au plus UbuntuPerRound par tour,
// puis pas avant une semaine ; un échec arrête le tour et attend une heure ; la source coupée
// oublie tout.
func TestRefreshUbuntu(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	old := UbuntuSpacing
	UbuntuSpacing = 0
	t.Cleanup(func() { UbuntuSpacing = old })
	f := &fakeUbuntu{}
	c := &Collector{Store: st, Ubuntu: f}
	must(st.ReplacePackages(ctx, "image:u", []store.Pkg{{Ecosystem: "Ubuntu:24.04", Name: "openssh", Version: "1:9.6p1-3ubuntu13"}}, ""))
	must(st.ReplacePackages(ctx, "image:d", []store.Pkg{{Ecosystem: "Debian:13", Name: "openssh", Version: "1:10.0p1-7"}}, ""))
	var ids []string
	for i := range UbuntuPerRound + 5 {
		id := fmt.Sprintf("CVE-2025-%05d", i)
		must(st.UpsertVuln(ctx, store.Vuln{ID: "UBUNTU-" + id, CVEs: []string{id}}))
		ids = append(ids, "UBUNTU-"+id)
	}
	must(st.UpsertVuln(ctx, store.Vuln{ID: "UBUNTU-CVE-2025-90000", CVEs: []string{"CVE-2025-90000"}}))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-CVE-2025-91000", CVEs: []string{"CVE-2025-91000"}}))
	var pvs []store.PkgVuln
	for _, id := range ids {
		pvs = append(pvs, store.PkgVuln{VulnID: id})
	}
	pvs = append(pvs, store.PkgVuln{VulnID: "UBUNTU-CVE-2025-90000", Fixed: "1:9.6p1-3ubuntu13.5"})
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Ubuntu:24.04", Name: "openssh", Version: "1:9.6p1-3ubuntu13"}, pvs))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:13", Name: "openssh", Version: "1:10.0p1-7"}, []store.PkgVuln{{VulnID: "DEBIAN-CVE-2025-91000"}}))

	if w := c.refreshUbuntu(ctx); w != nil || len(f.asked) != UbuntuPerRound {
		t.Fatalf("premier tour : %v, %d fiches", w, len(f.asked))
	}
	for _, cve := range f.asked {
		if cve == "CVE-2025-90000" || cve == "CVE-2025-91000" {
			t.Fatalf("lue sans raison : %s", cve)
		}
	}
	f.asked = nil
	f.fail = "CVE-2025-00202"
	if w := c.refreshUbuntu(ctx); len(w) != 1 || len(f.asked) != 3 {
		t.Fatalf("second tour : %v, %v", w, f.asked)
	}
	f.asked = nil
	c.refreshUbuntu(ctx)
	if len(f.asked) != 0 {
		t.Fatal("redemandé avant l'heure")
	}
	c.ubuntuRetry = time.Time{}
	f.fail = ""
	c.refreshUbuntu(ctx)
	if len(f.asked) != 3 { // 202, 203, 204 ; les autres attendent une semaine
		t.Fatalf("reprise : %v", f.asked)
	}
	feeds, _ := st.Feeds(ctx)
	if feeds[store.FeedUbuntu].Count != UbuntuPerRound+5 {
		t.Errorf("source : %+v", feeds[store.FeedUbuntu])
	}
	c.Ubuntu = nil
	if w := c.refreshUbuntu(ctx); w != nil {
		t.Fatal(w)
	}
	if feeds, _ := st.Feeds(ctx); feeds[store.FeedUbuntu].Name != "" {
		t.Error("source coupée encore notée")
	}
	if left, _ := st.UbuntuToCheck(ctx, time.Now(), 10); len(left) != 10 {
		t.Errorf("lectures non oubliées : %v", left)
	}
}
