package remote

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// folder et labels s'ajoutent aux cibles et aux constats ; ?folder= restreint les lectures.
func TestFolderFields(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "express", Version: "4"}}, ""))
	must(e.st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:shop", Kind: "container", Name: "shop", Source: "image:web", CoolifyGit: "c/shop main abc"},
		{ID: "vps1/container:blog", Kind: "container", Name: "blog", Source: "image:web", CoolifyGit: "me/blog main abc"},
	}, ""))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-x", Severity: "HIGH", Score: 7.5}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "express", Version: "4"}, []store.PkgVuln{{VulnID: "GHSA-x"}}))
	must(e.st.SetFleetRules(ctx, "client-a=shop", "env:prod=*"))

	tok := e.session()
	code, out := e.call("GET", "/api/v1/findings?folder=client-a", tok, nil)
	fs, _ := out["findings"].([]any)
	if code != 200 || len(fs) != 1 {
		t.Fatalf("findings?folder= : %d %v", code, out)
	}
	f := fs[0].(map[string]any)
	if f["target_name"] != "shop" || f["folder"] != "client-a" || f["labels"].([]any)[0] != "env:prod" {
		t.Errorf("constat : %v", f)
	}
	code, sum := e.call("GET", "/api/v1/summary?folder=client-a", tok, nil)
	ts, _ := sum["targets"].([]any)
	folders, _ := sum["folders"].([]any)
	if code != 200 || len(ts) != 1 || sum["folder"] != "client-a" || len(folders) != 1 || ts[0].(map[string]any)["folder"] != "client-a" {
		t.Fatalf("summary?folder= : %d %v", code, sum)
	}
	if _, sum = e.call("GET", "/api/v1/summary", tok, nil); len(sum["targets"].([]any)) != 2 || sum["folder"] != nil {
		t.Errorf("sans paramètre, rien ne change : %v", sum)
	}
}
