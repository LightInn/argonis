package remote

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

// Une décision sur un geste entier, prise depuis l'appareil : le plan la montre, le geste n'est
// plus urgent et est compté dans decided ; retirée, il redevient urgent.
func TestActionDecisionAPI(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "express", Version: "4"}}, ""))
	must(e.st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:web", Kind: "container", Name: "web", Source: "image:web", CoolifyGit: "github.com/me/web"}}, ""))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-x", Summary: "RCE", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-X"}}))
	must(e.st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-X"}}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "express", Version: "4"}, []store.PkgVuln{{VulnID: "GHSA-x", Fixed: "4.1"}}))
	tok := e.session()
	_, plan := e.call("GET", "/api/v1/actions", tok, nil)
	acts := plan["actions"].([]any)
	if len(acts) != 1 || acts[0].(map[string]any)["urgent"] != true {
		t.Fatalf("un geste urgent attendu : %v", plan)
	}
	id := acts[0].(map[string]any)["id"].(string)

	body := map[string]string{"action_id": id, "status": "accepted", "note": "service interne, sans entrée"}
	if code, _ := e.call("POST", "/api/v1/actions/decision", "", body); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	if code, out := e.call("POST", "/api/v1/actions/decision", tok, body); code != 200 || out["decision"].(map[string]any)["status"] != "accepted" {
		t.Fatalf("décision : %d %v", code, out)
	}
	_, plan = e.call("GET", "/api/v1/actions", tok, nil)
	a := plan["actions"].([]any)[0].(map[string]any)
	if d, _ := a["decision"].(map[string]any); a["urgent"] != false || plan["decided"] != float64(1) || plan["urgent"] != float64(0) ||
		d["note"] != "service interne, sans entrée" || d["lapsed"] != false {
		t.Fatalf("plan après décision : %v", plan)
	}
	for _, b := range []map[string]string{
		{"action_id": id, "status": "accepted"},                         // sans raison
		{"action_id": id, "status": "false_positive", "note": "x"},      // pas pour un geste
		{"action_id": id, "status": "postponed", "until": "2001-01-01"}, // date passée
		{"status": "in_progress"},
	} {
		if code, _ := e.call("POST", "/api/v1/actions/decision", tok, b); code != 400 {
			t.Errorf("%v : %d, attendu 400", b, code)
		}
	}
	if code, _ := e.call("POST", "/api/v1/actions/decision", tok, map[string]string{"action_id": "image|inconnu", "status": "in_progress"}); code != 404 {
		t.Errorf("geste inconnu : %d", code)
	}
	if code, out := e.call("POST", "/api/v1/actions/decision", tok, map[string]string{"action_id": id, "status": "open"}); code != 200 || out["decision"] != nil {
		t.Fatalf("décision retirée : %d %v", code, out)
	}
	_, plan = e.call("GET", "/api/v1/actions", tok, nil)
	if a := plan["actions"].([]any)[0].(map[string]any); a["urgent"] != true || a["decision"] != nil {
		t.Fatalf("plan après retrait : %v", a)
	}
}
