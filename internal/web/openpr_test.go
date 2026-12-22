package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

const opFile = "flux/tooling/apps/infisical/helmrelease.yaml"

// infisicalStore : l'image Infisical tourne en v0.167.23, la ligne des values est dans le dépôt « infra »,
// la v0.167.28 est connue ; prs : les PR de Renovate déjà vues.
func infisicalStore(t *testing.T, prs []store.RepoPR) (*store.Store, store.Action) {
	t.Helper()
	ctx := context.Background()
	st := seed(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:inf", []store.Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	flux := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "infisical", Workload: "Deployment/infisical", Container: "infisical", Release: "infisical", Chart: "infisical-standalone"}
	must(st.SyncTargets(ctx, "infra.tooling.m1", []store.Target{{
		ID: "n/container:infisical/infisical", Kind: "container", Name: "infisical/infisical",
		Image: "infisical/infisical:v0.167.23", Source: "image:inf", Project: "infisical", Deploy: flux,
	}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2026-1"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-1"}})) // exploitée : elle concerne l'utilisateur, une PR qui la corrige est « prête »
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}, []store.PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(st.ReplaceBumps(ctx, "infra", []store.Bump{{
		ID: "i1", Scope: "infra", Repo: "infra", File: opFile, Line: 20, Kind: "image", Name: "infisical/infisical",
		Current: "v0.167.23", Latest: "v0.167.28", Owner: "infisical", Namespace: "infisical",
	}}))
	must(st.SetMeta(ctx, store.MetaRepoCount, "1"))
	if len(prs) > 0 {
		must(st.ReplaceRepoPRs(ctx, "infra", prs))
	}
	plan, err := st.Actions(ctx, "", "")
	must(err)
	for _, a := range plan.Actions {
		if a.Kind == store.ActImage {
			return st, a
		}
	}
	t.Fatalf("pas d'action d'image : %+v", plan.Actions)
	return nil, store.Action{}
}

func renovatePR(ci string) store.RepoPR {
	return store.RepoPR{
		Scope: "infra", Number: 457, Title: "update infisical", URL: "https://github.com/o/infra/pull/457", Branch: "renovate/infisical",
		CI: ci, UpdatedAt: time.Now(), Changes: []store.PRChange{{File: opFile, Old: "v0.167.23", New: "v0.167.28", Context: "repository: infisical/infisical\n tag: v0.167.23"}},
	}
}

func enableOpenPR(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := settings.Apply(context.Background(), st, settings.BaseFromView(nil), settings.Change{Set: map[string]string{
		"connectors.open_pr": "true", "connectors.github_write_token": "ghp_SECRETWRITE",
	}}); err != nil {
		t.Fatal(err)
	}
}

func TestOpenPRButtonOnlyWithoutPR(t *testing.T) {
	st, _ := infisicalStore(t, nil)
	srv, _ := New(st, "", "test")
	body := getGestes(t, srv.Handler(), "/correctifs")
	if !strings.Contains(body, `hx-post="/actions/open-pr"`) || !strings.Contains(body, "Ouvrir la PR") {
		t.Fatalf("bouton absent :\n%s", body)
	}
	st2, _ := infisicalStore(t, []store.RepoPR{renovatePR("success")})
	srv2, _ := New(st2, "", "test")
	_, body, _ = get(t, srv2.Handler(), "GET", "/correctifs", nil)
	if strings.Contains(body, "Ouvrir la PR") {
		t.Fatalf("une PR existe : pas de bouton")
	}
}

func TestOpenPRPostRequiresHTMXAndSetting(t *testing.T) {
	st, a := infisicalStore(t, nil)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	form := url.Values{"action": {a.ID}, "repo": {"infra"}, "file": {opFile}}
	if w := post(t, h, "/actions/open-pr", form, false); w.Code != 403 {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	// Réglage désactivé : une raison, aucune demande déposée.
	w := post(t, h, "/actions/open-pr", form, true)
	if !strings.Contains(w.Body.String(), "désactivée") {
		t.Errorf("raison attendue :\n%s", w.Body)
	}
	if raw, _ := st.Meta(context.Background(), store.MetaOpenPRRequest); raw != "" {
		t.Errorf("aucune demande ne doit partir : %s", raw)
	}
	enableOpenPR(t, st)
	w = post(t, h, "/actions/open-pr", form, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "/actions/open-pr/status") {
		t.Fatalf("la demande doit lancer le suivi :\n%s", w.Body)
	}
	if raw, _ := st.Meta(context.Background(), store.MetaOpenPRRequest); !strings.Contains(raw, "v0.167.28") {
		t.Errorf("demande : %q", raw)
	}
	if strings.Contains(w.Body.String(), "ghp_SECRETWRITE") {
		t.Error("jeton exposé")
	}
	// Une deuxième demande avant la prise en charge est refusée avec une raison.
	if w := post(t, h, "/actions/open-pr", form, true); !strings.Contains(w.Body.String(), "déjà en cours") {
		t.Errorf("doublon :\n%s", w.Body)
	}
}

func TestOpenPRStatusFragments(t *testing.T) {
	st, a := infisicalStore(t, nil)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	ctx := context.Background()
	q := "?repo=infra&file=" + url.QueryEscape(opFile) + "&name=" + url.QueryEscape("infisical/infisical")
	_ = a
	hx := map[string]string{"HX-Request": "true"}
	_ = st.SetOpenPRResult(ctx, "infra", opFile, "infisical/infisical", store.OpenPRResult{State: "pending"})
	_, body, _ := get(t, h, "GET", "/actions/open-pr/status"+q, hx)
	if !strings.Contains(body, "hx-trigger=\"every 3s\"") {
		t.Errorf("en cours : le suivi continue :\n%s", body)
	}
	_ = st.SetOpenPRResult(ctx, "infra", opFile, "infisical/infisical", store.OpenPRResult{State: "ok", URL: "https://github.com/o/infra/pull/31", Number: 31})
	_, body, _ = get(t, h, "GET", "/actions/open-pr/status"+q, hx)
	if !strings.Contains(body, `href="https://github.com/o/infra/pull/31"`) || strings.Contains(body, "every 3s") {
		t.Errorf("succès :\n%s", body)
	}
	_ = st.SetOpenPRResult(ctx, "infra", opFile, "infisical/infisical", store.OpenPRResult{State: "error", Message: "GitHub refuse l'écriture sur o/infra (403)"})
	_, body, _ = get(t, h, "GET", "/actions/open-pr/status"+q, hx)
	if !strings.Contains(body, "GitHub refuse l&#39;écriture") || strings.Contains(body, "every 3s") {
		t.Errorf("échec :\n%s", body)
	}
	if code, _, _ := get(t, h, "GET", "/actions/open-pr/status"+q, nil); code != 403 {
		t.Errorf("sans HX-Request : %d", code)
	}
}

func TestReadyPRsFirstOnOverview(t *testing.T) {
	st, _ := infisicalStore(t, []store.RepoPR{renovatePR("success")})
	srv, _ := New(st, "", "test")
	_, body, _ := get(t, srv.Handler(), "GET", "/", nil)
	i, j := strings.Index(body, "À fusionner maintenant"), strings.Index(body, "PR #457")
	if i < 0 || j < i {
		t.Fatalf("section « À fusionner maintenant » attendue avant la PR :\n%s", body)
	}
	st2, _ := infisicalStore(t, []store.RepoPR{renovatePR("failure")})
	srv2, _ := New(st2, "", "test")
	if _, body, _ = get(t, srv2.Handler(), "GET", "/", nil); strings.Contains(body, "À fusionner maintenant") {
		t.Error("CI rouge : pas prête")
	}
}

// Une PR majeure, CI vert compris, quitte « À fusionner maintenant » et porte sa mention.
func TestMajorPRIsToPrepare(t *testing.T) {
	pr := renovatePR("success")
	pr.Changes[0].New = "v1.0.0"
	st, _ := infisicalStore(t, []store.RepoPR{pr})
	srv, _ := New(st, "", "test")
	for _, page := range []string{"/", "/correctifs"} {
		_, body, _ := get(t, srv.Handler(), "GET", page, nil)
		if strings.Contains(body, "À fusionner maintenant") || !strings.Contains(body, `<span class="tag tag-leap">majeure</span>`) {
			t.Errorf("%s : la montée majeure se prépare", page)
		}
	}
	// Sans urgence, elle a sa section.
	if err := st.ReplaceKEV(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, body, _ := get(t, srv.Handler(), "GET", "/correctifs", nil); !strings.Contains(body, "À préparer <span") {
		t.Error("section « À préparer » attendue")
	}
}

func TestSettingsPageExplainsWriteToken(t *testing.T) {
	st := seed(t)
	srv, _ := New(st, "", "test")
	_, body, _ := get(t, srv.Handler(), "GET", "/parametres?tab=connectors", nil)
	for _, want := range []string{"connectors.github_write_token", "connectors.open_pr", "Contents : Read and write", "Pull requests : Read and write"} {
		if !strings.Contains(body, want) {
			t.Errorf("%q absent de la page des connecteurs", want)
		}
	}
}
