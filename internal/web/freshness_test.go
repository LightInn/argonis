package web

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// QA v0.15.0 : la première page affichée après une écriture du collecteur la montre déjà ;
// avant, elle servait l'instantané d'avant, et la page suivante le nouveau (« 1 geste urgent »
// à l'Aperçu, 4 dans À faire, le temps d'un rechargement).
func TestCollectorWriteSeenByFirstPage(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	open := func() *store.Store {
		st, err := store.Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	collector := open()
	lodash := store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}
	must(collector.ReplacePackages(ctx, "image:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, ""))
	must(collector.SyncTargets(ctx, "vps1", []store.Target{{
		ID: "vps1/container:blog", Kind: "container", Name: "blog", Image: "blog:latest", Source: "image:blog",
		State: "running", CoolifyGit: "me/blog main abc1234",
	}}, ""))
	must(collector.UpsertVuln(ctx, store.Vuln{ID: "GHSA-ancienne", Summary: "Faille déjà connue", Severity: "HIGH", Score: 7.5}))
	must(collector.SetPackageVulns(ctx, lodash, []store.PkgVuln{{VulnID: "GHSA-ancienne", Fixed: "4.17.21"}}))

	web := open()
	web.EnableReadCache(defaultCacheTTL, 4)
	srv, _ := New(web, "", "test")
	h := srv.Handler()
	if _, body, _ := get(t, h, "GET", "/failles", nil); !strings.Contains(body, "Faille déjà connue") {
		t.Fatalf("première visite :\n%s", body)
	}

	// Fin d'une analyse : la dernière écriture arrive après un moment sans calcul (au moins
	// l'intervalle entre deux recalculs, une seconde).
	time.Sleep(1100 * time.Millisecond)
	must(collector.UpsertVuln(ctx, store.Vuln{ID: "GHSA-neuve", Summary: "Faille toute neuve", Severity: "CRITICAL", Score: 9.8}))
	must(collector.SetPackageVulns(ctx, lodash, []store.PkgVuln{{VulnID: "GHSA-ancienne", Fixed: "4.17.21"}, {VulnID: "GHSA-neuve", Fixed: "4.17.21"}}))
	for _, page := range []string{"/failles", "/failles?q=lodash"} {
		if _, body, _ := get(t, h, "GET", page, nil); !strings.Contains(body, "Faille toute neuve") {
			t.Fatalf("%s, juste après l'écriture du collecteur : la nouvelle faille manque\n%s", page, body)
		}
	}
}
