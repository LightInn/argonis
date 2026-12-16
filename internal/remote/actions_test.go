package remote

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

func TestActionsAPI(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.st.ReplacePackages(ctx, "host:vps1", []store.Pkg{{Ecosystem: "Ubuntu:24.04", Name: "sudo", Version: "1.9"}}, ""))
	must(e.st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/host", Kind: "host", Name: "vps1", Source: "host:vps1"}}, ""))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "USN-sudo", Severity: "HIGH", Score: 7.8}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Ubuntu:24.04", Name: "sudo", Version: "1.9"}, []store.PkgVuln{{VulnID: "USN-sudo", Fixed: "1.9.1"}}))

	if code, _ := e.call("GET", "/api/v1/actions", "", nil); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	tok := e.session()
	code, out := e.call("GET", "/api/v1/actions", tok, nil)
	if code != 200 {
		t.Fatalf("plan : %d %v", code, out)
	}
	acts := out["actions"].([]any)
	if len(acts) != 1 || out["fixable"].(float64) != 1 {
		t.Fatalf("plan : %v", out)
	}
	a := acts[0].(map[string]any)
	if a["kind"] != "host" || a["fixes"].(float64) != 1 || a["priority_level"] == "" || len(a["targets"].([]any)) != 1 || a["vulns"].([]any)[0] != "USN-sudo" {
		t.Errorf("action : %v", a)
	}
	for _, k := range []string{"steps", "links", "declared", "via"} {
		if _, ok := a[k].([]any); !ok {
			t.Errorf("%s doit être une liste : %v", k, a[k])
		}
	}
	if _, out := e.call("GET", "/api/v1/actions?project=ailleurs", tok, nil); len(out["actions"].([]any)) != 0 {
		t.Errorf("filtre projet : %v", out)
	}
}

func TestPlanOfDeclaredPR(t *testing.T) {
	pr := store.ActionPR{Number: 457, URL: "https://github.com/o/r/pull/457", Title: "update", To: "v0.167.28", State: "open", CI: "success"}
	p := PlanOf(store.ActionPlan{Actions: []store.Action{{ID: "image|x", Kind: "image", Declared: []store.ActionDecl{
		{Repo: "infra", File: "h.yaml", Line: 20, Current: "v0.167.23", Latest: "v0.167.28", Name: "infisical/infisical", PR: &pr, PRs: []store.ActionPR{pr}},
		{Repo: "infra", File: "k.yaml", Line: 3, Current: "1", Latest: "2"},
	}, DeclAmbiguous: true}}})
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Actions []map[string]any `json:"actions"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	decl := out.Actions[0]["declared"].([]any)
	with, without := decl[0].(map[string]any), decl[1].(map[string]any)
	got := with["pr"].(map[string]any)
	if got["number"].(float64) != 457 || got["state"] != "open" || got["ci"] != "success" || got["to"] != "v0.167.28" || got["url"] == "" ||
		len(with["prs"].([]any)) != 1 || with["name"] != "infisical/infisical" {
		t.Errorf("pr : %v", with)
	}
	if _, ok := without["pr"]; ok {
		t.Errorf("pas de PR : le champ est absent : %v", without)
	}
	if _, ok := without["prs"]; ok {
		t.Errorf("pas de PR : prs absent : %v", without)
	}
	if out.Actions[0]["declared_ambiguous"] != true {
		t.Errorf("declared_ambiguous : %v", out.Actions[0])
	}
}
