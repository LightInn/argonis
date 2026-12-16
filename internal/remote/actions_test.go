package remote

import (
	"context"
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
