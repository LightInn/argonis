package collector

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/feeds"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

type fakeFeeds struct {
	items map[string][]feeds.Item
	calls int
}

func (f *fakeFeeds) Fetch(_ context.Context, u string) ([]feeds.Item, error) {
	f.calls++
	if items, ok := f.items[u]; ok {
		return items, nil
	}
	return nil, errors.New("HTTP 404")
}

type fakeNVD struct{ asked []string }

func (*fakeNVD) Batch() int { return 5 }
func (f *fakeNVD) Score(_ context.Context, cve string) (intel.CVSS, error) {
	f.asked = append(f.asked, cve)
	return intel.CVSS{CVE: cve, Severity: "HIGH", Score: 8.1}, nil
}

func TestRefreshFeedsAndNVD(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:web", Kind: "container", Name: "web", Image: "ghcr.io/moi/blog:1", Source: "image:web"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-x", CVEs: []string{"CVE-2026-5"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}, []store.PkgVuln{{VulnID: "GHSA-x"}}))

	ff := &fakeFeeds{items: map[string][]feeds.Item{"https://a/rss": {
		{ID: "1", Title: "Prototype pollution in lodash", Link: "https://a/1"},
		{ID: "2", Title: "Unrelated thing in django"},
	}}}
	nvd := &fakeNVD{}
	c := &Collector{Store: st, Feeds: ff, FeedURLs: []string{"https://a/rss", "https://b/missing"}, NVD: nvd}

	if w := c.refreshFeeds(ctx); len(w) != 1 {
		t.Errorf("avertissements : %v", w)
	}
	got, err := st.Announcements(ctx, true, 10)
	must(err)
	if len(got) != 1 || got[0].Matches[0] != "lodash" {
		t.Fatalf("pré-annonces : %+v", got)
	}
	// Première lecture du flux : l'historique n'est pas signalé.
	if un, _ := st.UnnotifiedAnnouncements(ctx); len(un) != 0 {
		t.Errorf("historique signalé : %+v", un)
	}
	calls := ff.calls
	c.refreshFeeds(ctx) // moins de 30 min : rien n'est relu
	if ff.calls != calls {
		t.Error("flux relus trop tôt")
	}
	// Une nouvelle entrée après la première lecture est signalée.
	if _, err := st.SaveAnnouncements(ctx, "https://a/rss", []store.Announcement{{ID: "3", Title: "blog image rebuild", Matches: []string{"blog"}}}); err != nil {
		t.Fatal(err)
	}
	if un, _ := st.UnnotifiedAnnouncements(ctx); len(un) != 1 {
		t.Errorf("nouvelle pré-annonce non signalée : %+v", un)
	}

	if w := c.refreshNVD(ctx); len(w) != 0 || len(nvd.asked) != 1 || nvd.asked[0] != "CVE-2026-5" {
		t.Fatalf("NVD : %v %v", w, nvd.asked)
	}
	c.refreshNVD(ctx)
	if len(nvd.asked) != 1 {
		t.Errorf("CVE notée redemandée : %v", nvd.asked)
	}
}
