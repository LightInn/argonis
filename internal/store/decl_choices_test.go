package store

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

func TestDeclChoicesAskOnlyWhatIsAmbiguous(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:r", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(t, st.SyncTargets(ctx, "srv", []Target{{
		ID: "n/container:redis", Kind: "container", Name: "redis", Image: "redis:7-alpine", Source: "image:r",
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Namespace: "app", Workload: "Deployment/redis"},
	}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.ReplaceBumps(ctx, "a", []Bump{{ID: "a1", Scope: "a", Repo: "a", File: "x/redis.yaml", Line: 3, Kind: "image", Name: "redis", Current: "7-alpine", Latest: "8-alpine"}}))
	must(t, st.ReplaceBumps(ctx, "b", []Bump{{ID: "b1", Scope: "b", Repo: "b", File: "y/redis.yaml", Line: 9, Kind: "image", Name: "redis", Current: "7-alpine", Latest: "8-alpine"}}))
	must(t, st.SetMeta(ctx, MetaRepoCount, "2"))

	cs, err := st.DeclChoices(ctx)
	must(t, err)
	if len(cs) != 1 || cs[0].Name != "redis" || len(cs[0].Files) != 2 || len(cs[0].Options) != 1 ||
		cs[0].Options[0] != (TargetOption{Glob: "redis", Label: "srv / redis"}) {
		t.Fatalf("%+v", cs)
	}
	// Une règle tranche : plus rien à demander.
	must(t, st.SetMeta(ctx, MetaRepoMap, "a:x/redis.yaml=redis"))
	if cs, err := st.DeclChoices(ctx); err != nil || len(cs) != 0 {
		t.Fatalf("%+v %v", cs, err)
	}
}

func TestTargetOptionsPreferClustersWhenTheyDiffer(t *testing.T) {
	got := targetOptions([]ActionTarget{{ID: "1", Name: "redis", Node: "prod"}, {ID: "2", Name: "redis", Node: "staging"}, {ID: "3", Name: "redis-2", Node: "prod"}})
	if len(got) != 2 || got[0].Glob != "prod" || got[1].Glob != "staging" {
		t.Fatalf("%+v", got)
	}
}

func TestSeenImagesAndCatalog(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.SyncTargets(ctx, "srv", []Target{
		{ID: "a", Kind: "container", Name: "a", Image: "ghcr.io/moi/a:1"},
		{ID: "b", Kind: "container", Name: "b", Image: "harbor.x/p/b:1", Own: true},
	}, ""))
	seen, err := st.SeenImages(ctx)
	must(t, err)
	if len(seen) != 2 || seen[0] != (SeenImage{Image: "ghcr.io/moi/a:1"}) || !seen[1].Own {
		t.Fatalf("%+v", seen)
	}
	if c := st.RepoCatalog(ctx); c.Pending || len(c.Repos) != 0 || c.Repos == nil {
		t.Fatalf("%+v", c)
	}
	must(t, st.RequestRepoCatalog(ctx))
	if !st.RepoCatalog(ctx).Pending {
		t.Fatal("demande en attente")
	}
	must(t, st.SetRepoCatalog(ctx, RepoCatalog{Repos: []CatalogRepo{{FullName: "o/r", Branch: "main"}}}))
	if c := st.RepoCatalog(ctx); len(c.Repos) != 1 || c.Repos[0].FullName != "o/r" {
		t.Fatalf("%+v", c)
	}
}
