package remote

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

func TestHistoryAPI(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pkg := func(v string) []store.Pkg {
		return []store.Pkg{{Ecosystem: "npm", Name: "tar", Version: v, Location: "app/pnpm-lock.yaml", Dep: "direct"}}
	}
	deploy := func(v string) {
		must(e.st.ReplacePackages(ctx, "image:app", pkg(v), ""))
		must(e.st.SyncTargets(ctx, "vps1", []store.Target{{
			ID: "vps1/container:app", Kind: "container", Name: "app", Image: "app:1",
			Source: "image:app", CoolifyGit: "moi/app", CoolifyName: "app", Project: "prod",
		}}, ""))
	}
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "CVE-A", Severity: "HIGH", Score: 7.5}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "tar", Version: "7.5.23"}, []store.PkgVuln{{VulnID: "CVE-A", Fixed: "8.0.0"}}))

	if code, _ := e.call("GET", "/api/v1/history", "", nil); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	tok := e.session()
	code, out := e.call("GET", "/api/v1/history", tok, nil)
	if code != 200 || out["since"] != "" || len(out["events"].([]any)) != 0 || len(out["days"].([]any)) != 0 {
		t.Fatalf("avant tout suivi : %d %v", code, out)
	}

	deploy("7.5.23")
	must(e.st.RecordHistory(ctx)) // la première analyse retient l'état
	deploy("8.1.5")
	must(e.st.RecordHistory(ctx)) // la faille disparaît : corrigée

	_, out = e.call("GET", "/api/v1/history?period=all", tok, nil)
	if days := out["days"].([]any); len(days) != 1 { // le suivi a commencé aujourd'hui
		t.Errorf("jours : %v", days)
	}
	if u := out["units"].(map[string]any); u["open"] != "finding" || u["new"] != "event" {
		t.Errorf("unités : %v", u)
	}
	evs := out["events"].([]any)
	if out["since"] == "" || len(evs) != 1 {
		t.Fatalf("journal : %v", out)
	}
	ev := evs[0].(map[string]any)
	if ev["kind"] != "fixed" || ev["label"] != "corrigée" || ev["vuln_id"] != "CVE-A" || ev["to_version"] != "8.1.5" || ev["priority_level"] == "" {
		t.Errorf("événement : %v", ev)
	}
	if w := out["week"].(map[string]any); w["resolved"].(float64) != 1 || w["fixed"].(float64) != 1 {
		t.Errorf("semaine : %v", w)
	}
	if _, out := e.call("GET", "/api/v1/history?kind=new", tok, nil); len(out["events"].([]any)) != 0 {
		t.Errorf("filtre nouvelles : %v", out["events"])
	}
	_, out = e.call("GET", "/api/v1/history?group=1&kind=resolved&q=TAR", tok, nil)
	gs, _ := out["groups"].([]any)
	if len(gs) != 1 || len(out["events"].([]any)) != 0 {
		t.Fatalf("regroupé : %v", out)
	}
	if g := gs[0].(map[string]any); g["package"] != "tar" || g["count"].(float64) != 1 || g["vuln_id"] != "CVE-A" {
		t.Errorf("entrée : %v", g)
	}
	if _, out := e.call("GET", "/api/v1/history?severity=low", tok, nil); len(out["events"].([]any)) != 0 {
		t.Errorf("filtre de gravité : %v", out["events"])
	}
	for _, q := range []string{"severity=x", "kind=x", "period=3", "day=hier", "limit=0"} {
		if code, _ := e.call("GET", "/api/v1/history?"+q, tok, nil); code != 400 {
			t.Errorf("%s : %d", q, code)
		}
	}
}
