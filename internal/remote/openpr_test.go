package remote

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

const opFile = "flux/apps/infisical/helmrelease.yaml"

func infisicalEnv(t *testing.T, prs []store.RepoPR) *env {
	t.Helper()
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.st.ReplacePackages(ctx, "image:inf", []store.Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	flux := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "infisical", Workload: "Deployment/infisical", Container: "infisical", Release: "infisical", Chart: "infisical-standalone"}
	must(e.st.SyncTargets(ctx, "infra.m1", []store.Target{{
		ID: "n/container:infisical/infisical", Kind: "container", Name: "infisical/infisical", Image: "infisical/infisical:v0.167.23",
		Source: "image:inf", Project: "infisical", Deploy: flux,
	}}, ""))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2026-1"}}))
	must(e.st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-1"}})) // exploitée : elle concerne l'utilisateur, une PR qui la corrige est « prête »
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}, []store.PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(e.st.ReplaceBumps(ctx, "infra", []store.Bump{{
		ID: "i1", Scope: "infra", Repo: "infra", File: opFile, Line: 20, Kind: "image", Name: "infisical/infisical",
		Current: "v0.167.23", Latest: "v0.167.28", Owner: "infisical", Namespace: "infisical",
	}}))
	must(e.st.SetMeta(ctx, store.MetaRepoCount, "1"))
	if len(prs) > 0 {
		must(e.st.ReplaceRepoPRs(ctx, "infra", prs))
	}
	return e
}

func prOn(ci string) store.RepoPR {
	return store.RepoPR{
		Scope: "infra", Number: 457, Title: "update", URL: "https://github.com/o/infra/pull/457", Branch: "renovate/x", CI: ci, UpdatedAt: time.Now(),
		Changes: []store.PRChange{{File: opFile, Old: "v0.167.23", New: "v0.167.28", Context: "repository: infisical/infisical\n tag: v0.167.23"}},
	}
}

func TestPlanExposesCanOpenPR(t *testing.T) {
	e := infisicalEnv(t, nil)
	tok := e.session()
	_, out := e.call("GET", "/api/v1/actions", tok, nil)
	a := out["actions"].([]any)[0].(map[string]any)
	if a["can_open_pr"] != true || a["ready_to_merge"] != false {
		t.Errorf("action : %v", a)
	}
	if d := a["declared"].([]any)[0].(map[string]any); d["can_open_pr"] != true {
		t.Errorf("déclaration : %v", d)
	}
	op := out["open_pr"].(map[string]any)
	if op["enabled"] != false || !strings.Contains(op["reason"].(string), "désactivée") {
		t.Errorf("open_pr : %v", op)
	}
	if out["ready"].(float64) != 0 {
		t.Errorf("ready : %v", out["ready"])
	}
	// Avec une PR prête : plus de bouton, mais « prête à fusionner », en tête.
	e2 := infisicalEnv(t, []store.RepoPR{prOn("success")})
	_, out = e2.call("GET", "/api/v1/actions", e2.session(), nil)
	a = out["actions"].([]any)[0].(map[string]any)
	if a["can_open_pr"] != false || a["ready_to_merge"] != true || out["ready"].(float64) != 1 {
		t.Errorf("PR prête : %v / %v", a, out["ready"])
	}
}

func TestOpenPREndpoint(t *testing.T) {
	e := infisicalEnv(t, nil)
	tok := e.session()
	_, plan := e.call("GET", "/api/v1/actions", tok, nil)
	id := plan["actions"].([]any)[0].(map[string]any)["id"].(string)
	body := map[string]string{"action": id, "repo": "infra", "file": opFile}

	if code, _ := e.call("POST", "/api/v1/actions/open-pr", "", body); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	// Désactivé : refus explicite, aucune demande.
	code, out := e.call("POST", "/api/v1/actions/open-pr", tok, body)
	if code != 409 || out["code"] != "open_pr_disabled" {
		t.Fatalf("désactivé : %d %v", code, out)
	}
	if _, err := settings.Apply(context.Background(), e.st, settings.BaseFromView(nil), settings.Change{Set: map[string]string{
		"connectors.open_pr": "true", "connectors.github_write_token": "ghp_SECRETWRITE",
	}}); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.call("POST", "/api/v1/actions/open-pr", tok, map[string]string{"action": id}); code != 400 {
		t.Errorf("repo et file requis : %d", code)
	}
	if code, _ := e.call("POST", "/api/v1/actions/open-pr", tok, map[string]string{"action": "inconnue", "repo": "infra", "file": opFile}); code != 404 {
		t.Errorf("action inconnue : %d", code)
	}
	code, out = e.call("POST", "/api/v1/actions/open-pr", tok, body)
	if code != 202 || out["requested"] != true || out["name"] != "infisical/infisical" {
		t.Fatalf("demande : %d %v", code, out)
	}
	if code, out = e.call("POST", "/api/v1/actions/open-pr", tok, body); code != 409 || out["code"] != "open_pr_busy" {
		t.Errorf("doublon : %d %v", code, out)
	}
	// Suivi : en attente, puis le résultat du collecteur.
	q := "/api/v1/actions/open-pr?" + url.Values{"repo": {"infra"}, "file": {opFile}, "name": {"infisical/infisical"}}.Encode()
	if code, out = e.call("GET", q, tok, nil); code != 200 || out["state"] != "pending" {
		t.Fatalf("suivi : %d %v", code, out)
	}
	_ = e.st.SetOpenPRResult(context.Background(), "infra", opFile, "infisical/infisical", store.OpenPRResult{State: "ok", URL: "https://github.com/o/infra/pull/31", Number: 31})
	if code, out = e.call("GET", q, tok, nil); out["state"] != "ok" || out["url"] != "https://github.com/o/infra/pull/31" || out["number"].(float64) != 31 {
		t.Fatalf("résultat : %d %v", code, out)
	}
	if code, _ = e.call("GET", "/api/v1/actions/open-pr?repo=x&file=y&name=z", tok, nil); code != 404 {
		t.Errorf("inconnu : %d", code)
	}
	// Le jeton ne sort jamais.
	if _, out := e.call("GET", "/api/v1/settings", tok, nil); strings.Contains(toJSON(out), "ghp_SECRETWRITE") {
		t.Error("jeton exposé par l'API")
	}
}

func toJSON(m map[string]any) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(fmtAny(m), "\n", ""), "\t", ""))
}

func fmtAny(m map[string]any) string {
	b, _ := json.Marshal(m)
	return string(b)
}
