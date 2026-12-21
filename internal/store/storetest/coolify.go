package storetest

import (
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// CoolifyApp : une application Coolify (blog, image nginx sur Debian, UUID app123) dont openssl a
// une faille corrigée. Rend la base et le geste d'image ou de reconstruction qui la corrige.
func CoolifyApp(tb testing.TB) (*store.Store, store.Action) {
	tb.Helper()
	return CoolifyAppAt(tb, filepath.Join(tb.TempDir(), "a.db"))
}

// CoolifyAppAt : CoolifyApp dans la base du chemin donné (un test qui écrit la base à la main).
func CoolifyAppAt(tb testing.TB, path string) (*store.Store, store.Action) {
	tb.Helper()
	ctx := tb.Context()
	st := OpenAt(tb, path)
	must := func(err error) {
		tb.Helper()
		if err != nil {
			tb.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:blog", []store.Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{
		ID: "vps1/container:blog", Kind: "container", Name: "blog-1", Image: "nginx:1.25", Source: "image:blog", State: "running",
		CoolifyUUID: "app123", CoolifyName: "blog", CoolifyKind: "application", CoolifyProject: "Perso / production", CoolifyGit: "me/blog main abc",
	}}, ""))
	must(st.SaveCoolifyResources(ctx, []store.CoolifyResource{{ID: 7, UUID: "app123", Name: "blog", Kind: "application", Project: "Perso / production"}}))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}, []store.PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	plan, err := st.Actions(ctx, "", "")
	must(err)
	for _, a := range plan.Actions {
		if store.Redeployable(a.Kind) {
			return st, a
		}
	}
	tb.Fatalf("pas de geste d'image ni de reconstruction : %+v", plan.Actions)
	return nil, store.Action{}
}
