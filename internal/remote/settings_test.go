package remote

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/LightInn/argonis/internal/store"
)

// session appaire un appareil, le confirme et ouvre une session.
func (e *env) session() string {
	e.t.Helper()
	ctx := context.Background()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		e.t.Fatal(err)
	}
	pc, _, _ := e.st.CreatePairCode(ctx)
	_, out := e.call("POST", "/api/v1/pair", "", map[string]string{"code": pc, "device_name": "PC", "recipient": id.Recipient().String()})
	dev := out["device_id"].(string)
	if err := e.st.SetDeviceStatus(ctx, dev, store.DeviceApproved); err != nil {
		e.t.Fatal(err)
	}
	code, s := e.login(dev, id)
	if code != 200 {
		e.t.Fatalf("session : %d %v", code, s)
	}
	return s["token"].(string)
}

func TestSettingsAPI(t *testing.T) {
	e := setup(t)
	if code, _ := e.call("GET", "/api/v1/settings", "", nil); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	tok := e.session()

	code, out := e.call("GET", "/api/v1/settings", tok, nil)
	if code != 200 || len(out["groups"].([]any)) != 6 || len(out["fields"].([]any)) < 10 || out["update"].(map[string]any)["version"] != "test" {
		t.Fatalf("lecture : %d %v", code, out)
	}

	// Modification : valeurs, destination d'alerte (secret), puis relecture sans le secret.
	secret := "https://discord.com/api/webhooks/42/API-SECRET"
	code, out = e.call("PATCH", "/api/v1/settings", tok, map[string]any{
		"set":    map[string]string{"alerts.min": "haute", "updates.auto": "true"},
		"append": map[string]string{"alerts.webhooks": secret},
	})
	if code != 200 {
		t.Fatalf("modification : %d %v", code, out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "API-SECRET") {
		t.Fatal("secret renvoyé par l'API")
	}
	fields := map[string]map[string]any{}
	for _, f := range out["fields"].([]any) {
		m := f.(map[string]any)
		fields[m["key"].(string)] = m
	}
	if fields["alerts.min"]["value"] != "haute" || fields["alerts.min"]["source"] != "réglage" || fields["updates.auto"]["value"] != "true" {
		t.Errorf("valeurs : %v", fields["alerts.min"])
	}
	hosts := fields["alerts.webhooks"]["hosts"].([]any)
	if len(hosts) != 1 || hosts[0].(map[string]any)["host"] != "discord.com" {
		t.Errorf("destinations : %v", hosts)
	}

	// Une valeur invalide est refusée avec un message ; rien n'est modifié.
	for _, body := range []map[string]any{
		{"set": map[string]string{"alerts.min": "critique"}},
		{"set": map[string]string{"nope": "1"}},
		{"append": map[string]string{"alerts.min": "x"}},
		{"set": map[string]string{"connectors.coolify_url": "https://c.fr"}}, // jeton manquant
	} {
		if code, out := e.call("PATCH", "/api/v1/settings", tok, body); code != 400 || out["code"] != CodeInvalid || out["error"] == "" {
			t.Errorf("%v : %d %v", body, code, out)
		}
	}
	_, out = e.call("GET", "/api/v1/settings", tok, nil)
	for _, f := range out["fields"].([]any) {
		if m := f.(map[string]any); m["key"] == "alerts.min" && m["value"] != "haute" {
			t.Errorf("modifié malgré l'erreur : %v", m)
		}
	}

	// Retour à la valeur du serveur.
	e.call("PATCH", "/api/v1/settings", tok, map[string]any{"clear": []string{"alerts.min"}})
	_, out = e.call("GET", "/api/v1/settings", tok, nil)
	for _, f := range out["fields"].([]any) {
		if m := f.(map[string]any); m["key"] == "alerts.min" && m["source"] != "environnement" {
			t.Errorf("clear : %v", m)
		}
	}

	// Message d'essai.
	if code, _ := e.call("POST", "/api/v1/settings/test-alert", tok, nil); code != 202 {
		t.Errorf("test : %d", code)
	}
	if req, _ := e.st.Meta(context.Background(), store.MetaNotifyTest); req == "" {
		t.Error("test non demandé")
	}

	// Rapport de la semaine envoyé tout de suite : la demande est visible dans les réglages.
	if code, _ := e.call("POST", "/api/v1/settings/report", tok, nil); code != 202 {
		t.Errorf("rapport : %d", code)
	}
	if _, out := e.call("GET", "/api/v1/settings", tok, nil); out["report"].(map[string]any)["pending"] != true {
		t.Errorf("rapport non demandé : %v", out["report"])
	}
}

// Sans destination, l'API refuse le rapport comme le dashboard, avec un code stable.
func TestReportNeedsADestination(t *testing.T) {
	e := setup(t)
	tok := e.session()
	code, out := e.call("POST", "/api/v1/settings/report", tok, nil)
	if code != http.StatusConflict || out["code"] != CodeNoHook || !strings.Contains(out["error"].(string), "aucune destination") {
		t.Fatalf("%d %v", code, out)
	}
	if req, _ := e.st.Meta(context.Background(), store.MetaReportRequest); req != "" {
		t.Error("aucun rapport ne doit être demandé")
	}
	// La destination dédiée suffit.
	if code, _ := e.call("PATCH", "/api/v1/settings", tok, map[string]any{"set": map[string]string{"alerts.report_webhook": "https://ntfy.sh/rapport"}}); code != 200 {
		t.Fatalf("patch : %d", code)
	}
	if code, _ := e.call("POST", "/api/v1/settings/report", tok, nil); code != http.StatusAccepted {
		t.Errorf("avec destination dédiée : %d", code)
	}
}

func TestUpdateAPI(t *testing.T) {
	e := setup(t)
	tok := e.session()
	ctx := context.Background()
	if code, out := e.call("POST", "/api/v1/update", tok, nil); code != 409 || out["code"] != "up_to_date" {
		t.Errorf("déjà à jour : %d %v", code, out)
	}
	_ = e.st.SetMeta(ctx, store.MetaUpdateLatest, "v9.9.9")
	_ = e.st.SetMeta(ctx, store.MetaUpdateChangelog, `[{"tag":"v9.9.9","date":"2026-12-01","notes":"Nouveautés"}]`)
	_, out := e.call("GET", "/api/v1/settings", tok, nil)
	u := out["update"].(map[string]any)
	if u["available"] != true || u["latest"] != "v9.9.9" || len(u["changelog"].([]any)) != 1 {
		t.Fatalf("état : %v", u)
	}
	if code, _ := e.call("POST", "/api/v1/update", tok, nil); code != 202 {
		t.Errorf("demande : %d", code)
	}
	if code, out := e.call("POST", "/api/v1/update", tok, nil); code != 409 || out["code"] != "update_running" {
		t.Errorf("deux fois : %d %v", code, out)
	}
}

func TestSummaryOverviewFields(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "express", Version: "4"}}, ""))
	must(e.st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:web", Kind: "container", Name: "web", Source: "image:web", CoolifyName: "blog", CoolifyProject: "perso", CoolifyGit: "github.com/me/blog"}}, ""))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-x", Summary: "Remote code execution in express", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-1"}}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "express", Version: "4"}, []store.PkgVuln{{VulnID: "GHSA-x"}}))
	sum, err := BuildSummary(ctx, e.st, "i", "v")
	must(err)
	if sum.New24h != 1 || sum.New7d != 1 || len(sum.TopRisks) != 1 || sum.TopRisks[0].Name != "blog" || sum.TopRisks[0].Project != "perso" {
		t.Errorf("synthèse : %+v", sum)
	}
	if sum.Patches == nil || len(sum.Patches) != 0 {
		t.Errorf("patches doit être un tableau vide : %#v", sum.Patches)
	}
	must(e.st.AppendPatchLog(ctx, time.Now(), []store.PatchEvent{{At: time.Now(), Kind: "version", Subject: "traefik", Summary: "3.1 → 3.2"}}))
	if sum, err = BuildSummary(ctx, e.st, "i", "v"); err != nil || len(sum.Patches) != 1 || sum.Patches[0].Kind != "version" || sum.Patches[0].IDs == nil {
		t.Errorf("patches : %+v %v", sum.Patches, err)
	}
	all, _ := e.st.Findings(ctx, store.FindingFilter{Limit: 10})
	f := FindingsOf(all)[0]
	if f.Impact != "RCE" || f.AlertStatus != "ouverte" {
		t.Errorf("impact : %s %s", f.Impact, f.AlertStatus)
	}
}

func TestConnectorTestAPI(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if code, _ := e.call("POST", "/api/v1/settings/test-connector", "", nil); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	tok := e.session()
	if code, _ := e.call("POST", "/api/v1/settings/test-connector", tok, nil); code != 202 {
		t.Fatalf("test : %d", code)
	}
	if req, _ := e.st.Meta(ctx, store.MetaConnTest); req == "" {
		t.Fatal("test non demandé")
	}
	_ = e.st.SetMeta(ctx, store.MetaConnTestRes, `{"at":"2026-12-16T10:00:00Z","ok":true,"message":"ok","repos":[{"name":"infra","ok":true,"message":"lisible"}],"prs":2}`)
	_, out := e.call("GET", "/api/v1/settings", tok, nil)
	ct, ok := out["connector_test"].(map[string]any)
	if !ok || ct["ok"] != true || ct["prs"].(float64) != 2 || len(ct["repos"].([]any)) != 1 || ct["pending"] != true {
		t.Fatalf("connector_test : %v", out["connector_test"])
	}
}

func TestSettingsAPINeverExposesGitHubToken(t *testing.T) {
	e := setup(t)
	tok := e.session()
	code, out := e.call("PATCH", "/api/v1/settings", tok, map[string]any{"set": map[string]string{"connectors.github_token": "ghp_TOP-SECRET-READ", "connectors.repos": "infra=https://github.com/o/infra.git"}})
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	_, out = e.call("GET", "/api/v1/settings", tok, nil)
	if b, _ := json.Marshal(out); strings.Contains(string(b), "TOP-SECRET-READ") {
		t.Fatalf("jeton exposé : %s", b)
	}
	for _, f := range out["fields"].([]any) {
		if m := f.(map[string]any); m["key"] == "connectors.github_token" && m["set"] != true {
			t.Errorf("le jeton doit apparaître comme renseigné : %v", m)
		}
	}
}

// Final #6 : l'échec de synchronisation des PR est visible dans l'API.
func TestSettingsAPIShowsPRSyncStatus(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_ = e.st.SetMeta(ctx, store.MetaPRMessage, "infra : jeton refusé par GitHub (401) : absent, expiré ou révoqué")
	_ = e.st.SetMeta(ctx, store.MetaPRSyncedAt, "2026-12-16T10:00:00Z")
	_, out := e.call("GET", "/api/v1/settings", e.session(), nil)
	ps, ok := out["pr_sync"].(map[string]any)
	if !ok || !strings.Contains(ps["message"].(string), "jeton refusé") || ps["at"] == "" {
		t.Fatalf("pr_sync : %v", out["pr_sync"])
	}
}

func TestRepoCatalogAPI(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if code, _ := e.call("POST", "/api/v1/settings/repo-catalog", "", nil); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	tok := e.session()
	if code, _ := e.call("POST", "/api/v1/settings/repo-catalog", tok, nil); code != 202 {
		t.Fatalf("demande : %d", code)
	}
	_ = e.st.SetRepoCatalog(ctx, store.RepoCatalog{Repos: []store.CatalogRepo{{FullName: "o/infra", Branch: "main", Private: true}}})
	_, out := e.call("GET", "/api/v1/settings", tok, nil)
	rc, ok := out["repo_catalog"].(map[string]any)
	if !ok || rc["pending"] != true || len(rc["repos"].([]any)) != 1 || rc["repos"].([]any)[0].(map[string]any)["full_name"] != "o/infra" {
		t.Fatalf("repo_catalog : %v", out["repo_catalog"])
	}
}
