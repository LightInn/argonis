package remote

import (
	"context"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

func TestTriageAPI(t *testing.T) {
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
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-x", Summary: "RCE", Severity: "CRITICAL", Score: 9.8}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "express", Version: "4"}, []store.PkgVuln{{VulnID: "GHSA-x"}}))

	body := map[string]string{"target_id": "vps1/container:web", "vuln_id": "GHSA-x", "status": "in_progress"}
	if code, _ := e.call("POST", "/api/v1/triage", "", body); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	tok := e.session()
	if code, out := e.call("POST", "/api/v1/triage", tok, body); code != 200 || out["status_label"] != "en cours" {
		t.Fatalf("en cours : %d %v", code, out)
	}
	_, out := e.call("GET", "/api/v1/findings", tok, nil)
	if f := out["findings"].([]any)[0].(map[string]any); f["status"] != "in_progress" {
		t.Errorf("suivi non relu : %v", f["status"])
	}

	// Les règles du dashboard : justification, date future, statut connu, cible connue
	for _, c := range []struct {
		body map[string]string
		code int
	}{
		{map[string]string{"target_id": "vps1/container:web", "vuln_id": "GHSA-x", "status": "false_positive"}, 400},
		{map[string]string{"target_id": "vps1/container:web", "vuln_id": "GHSA-x", "status": "postponed", "until": "2001-01-01"}, 400},
		{map[string]string{"target_id": "vps1/container:web", "vuln_id": "GHSA-x", "status": "fini"}, 400},
		{map[string]string{"target_id": "nulle-part", "vuln_id": "GHSA-x", "status": "in_progress"}, 404},
		{map[string]string{"vuln_id": "GHSA-x", "status": "in_progress"}, 400},
	} {
		if code, out := e.call("POST", "/api/v1/triage", tok, c.body); code != c.code {
			t.Errorf("%v : %d %v", c.body, code, out)
		}
	}

	until := time.Now().Add(72 * time.Hour).Format("2006-01-02")
	code, out := e.call("POST", "/api/v1/triage", tok, map[string]string{"target_id": "vps1/container:web", "vuln_id": "GHSA-x", "status": "postponed", "until": until, "note": "fenêtre de maintenance"})
	if code != 200 || out["until"] == "" {
		t.Fatalf("report : %d %v", code, out)
	}
	// L'auteur de la décision est l'appareil, par son nom (export d'audit).
	found, err := e.st.FindingRefs(ctx, store.FindingFilter{All: true, Limit: 10})
	must(err)
	dec, err := e.st.DecisionsOf(ctx, found)
	must(err)
	if d := dec[store.DecisionKey{TargetID: "vps1/container:web", VulnID: "GHSA-x"}]; d.By != "appareil « PC »" || d.At.IsZero() {
		t.Errorf("auteur de la décision : %+v", d)
	}
	// Reportée : écartée de la liste par défaut, présente avec dismissed=1
	if _, out := e.call("GET", "/api/v1/findings", tok, nil); len(out["findings"].([]any)) != 0 {
		t.Errorf("une faille reportée reste listée : %v", out)
	}
	if code, out := e.call("POST", "/api/v1/triage", tok, map[string]string{"target_id": "vps1/container:web", "vuln_id": "GHSA-x", "status": "open"}); code != 200 || out["note"] != "" {
		t.Fatalf("réouverture : %d %v", code, out)
	}
}

// Issues 40 et 41 : la décision groupée par l'API, et la proposition d'Argonis dans les constats.
func TestTriageGroupAPI(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pkgs := []store.Pkg{{Ecosystem: "npm", Name: "vite", Version: "5.4.21", DevOnly: true, Dep: "indirect", Path: "vitest > vite"}}
	must(e.st.ReplacePackages(ctx, "image:api", pkgs, ""))
	must(e.st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:api", Kind: "container", Name: "api", Source: "image:api", Project: "paiement", CoolifyGit: "github.com/me/api"},
		{ID: "vps1/container:worker", Kind: "container", Name: "worker", Source: "image:api", Project: "paiement", CoolifyGit: "github.com/me/api"},
	}, ""))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-vite", Severity: "HIGH", Score: 7.5, Summary: "Vite dev server: server.fs.deny bypass"}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "vite", Version: "5.4.21"}, []store.PkgVuln{{VulnID: "GHSA-vite", Fixed: "6.0.9"}}))
	tok := e.session()

	_, out := e.call("GET", "/api/v1/findings?relevance=all", tok, nil)
	f := out["findings"].([]any)[0].(map[string]any)
	sug, _ := f["suggested"].(map[string]any)
	if f["path"] != "vitest > vite" || sug["status"] != "accepted" || sug["note"] != "Argonis : Dépendance de développement, via vitest > vite." {
		t.Fatalf("constat : %v", f)
	}
	code, out := e.call("POST", "/api/v1/triage", tok, map[string]any{"target_id": "vps1/container:api", "vuln_id": "GHSA-vite", "status": sug["status"], "note": sug["note"], "group": true})
	if code != 200 || out["count"] != float64(2) || len(out["targets"].([]any)) != 2 {
		t.Fatalf("décision groupée : %d %v", code, out)
	}
	_, out = e.call("GET", "/api/v1/findings?relevance=all&dismissed=1", tok, nil)
	if fs := out["findings"].([]any); len(fs) != 2 || fs[0].(map[string]any)["suggested"] != nil {
		t.Errorf("décidés : %v", fs)
	}
}
