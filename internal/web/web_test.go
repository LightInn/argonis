package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func seed(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:sha256:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{
		ID: "vps1/container:app123", Kind: "container", Name: "app123-1", Image: "blog:latest",
		Source: "image:sha256:blog", State: "running", CoolifyUUID: "app123", CoolifyName: "Mon <blog>", CoolifyProject: "Perso / production", CoolifyGit: "me/blog main abc1234",
	}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{
		ID: "GHSA-aaaa-bbbb-cccc", Summary: "Prototype pollution", Severity: "CRITICAL", Score: 9.8,
		CVEs: []string{"CVE-2026-1111"}, References: []string{"https://example.org/a", "javascript:alert(1)"},
	}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"},
		[]store.PkgVuln{{VulnID: "GHSA-aaaa-bbbb-cccc", Fixed: "4.17.21"}}))
	return st
}

func get(t *testing.T, h http.Handler, method, path string, hdr map[string]string) (int, string, http.Header) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, http.NoBody)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	b, _ := io.ReadAll(rec.Body)
	return rec.Code, string(b), rec.Header()
}

func TestPages(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	code, body, hdr := get(t, h, "GET", "/", nil)
	if code != 200 || !strings.Contains(withGestes(t, func(p string) string { _, b, _ := get(t, h, "GET", p, nil); return b }, body), "GHSA-aaaa-bbbb-cccc") || !strings.Contains(body, "data-meta=") {
		t.Fatalf("accueil %d:\n%s", code, body)
	}
	if strings.Contains(body, "Mon <blog>") || !strings.Contains(body, "Mon &lt;blog&gt;") {
		t.Error("les noms doivent être échappés")
	}
	if !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Error("CSP manquante")
	}
	for path, want := range map[string]string{"/projets": "Perso / production", "/failles": "CVE-2026-1111", "/parametres": "Destinations", "/veille": "Avis sans numéro CVE"} {
		if code, body, _ = get(t, h, "GET", path, nil); code != 200 || !strings.Contains(body, want) {
			t.Errorf("%s %d : %q absent", path, code, want)
		}
	}

	if code, body, _ = get(t, h, "GET", "/findings?q=lodash&fixable=1", nil); code != 200 || !strings.Contains(body, "4.17.21") {
		t.Fatalf("filtre %d: %s", code, body)
	}
	if _, body, _ = get(t, h, "GET", "/findings?severity=LOW", nil); !strings.Contains(body, "Aucune faille") {
		t.Fatalf("filtre sévérité: %s", body)
	}
	if code, body, _ = get(t, h, "GET", "/targets/vps1%2Fcontainer:app123", nil); code != 200 || !strings.Contains(body, "Perso / production") || !strings.Contains(body, "/topology") {
		t.Fatalf("cible %d: %s", code, body)
	}
	if code, body, _ = get(t, h, "GET", "/triage/form?target=vps1%2Fcontainer:app123&vuln=GHSA-aaaa-bbbb-cccc", nil); code != 200 || !strings.Contains(body, "conseil") || !strings.Contains(body, "Réduire l&#39;exposition") {
		t.Fatalf("options de remédiation %d: %s", code, body)
	}
	code, body, _ = get(t, h, "GET", "/vulns/GHSA-aaaa-bbbb-cccc", nil)
	if code != 200 || !strings.Contains(body, "https://example.org/a") || strings.Contains(body, `href="javascript:`) {
		t.Fatalf("faille %d: %s", code, body)
	}
	if code, _, _ = get(t, h, "GET", "/vulns/NOPE", nil); code != 404 {
		t.Errorf("faille inconnue: %d", code)
	}
	for _, u := range []string{"/favicon.ico", "/static/favicon.svg", "/static/apple-touch-icon.png"} {
		if code, _, _ := get(t, h, "GET", u, nil); code != 200 {
			t.Errorf("%s : %d", u, code)
		}
	}
	if code, _, _ = get(t, h, "GET", "/static/htmx.min.js", nil); code != 200 {
		t.Errorf("htmx: %d", code)
	}
}

func TestScanRequest(t *testing.T) {
	st := seed(t)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	if code, _, _ := get(t, h, "POST", "/scan", nil); code != http.StatusForbidden {
		t.Fatalf("sans en-tête htmx: %d", code)
	}
	code, body, _ := get(t, h, "POST", "/scan", map[string]string{"HX-Request": "true"})
	if code != 200 || !strings.Contains(body, "Analyse demandée") {
		t.Fatalf("demande %d: %s", code, body)
	}
	if ok, _ := st.PendingScanRequest(context.Background()); !ok {
		t.Fatal("demande non enregistrée")
	}
}

func TestBasicAuth(t *testing.T) {
	srv, _ := New(seed(t), "s3cret", "test")
	h := srv.Handler()
	if code, _, _ := get(t, h, "GET", "/", nil); code != 401 {
		t.Fatalf("sans mot de passe: %d", code)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	req.SetBasicAuth("argonis", "s3cret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("avec mot de passe: %d", rec.Code)
	}
	if code, _, _ := get(t, h, "GET", "/healthz", nil); code != 200 {
		t.Fatalf("healthz: %d", code)
	}
}

func TestBumpsPage(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.ReplaceBumps(ctx, "gitops", []store.Bump{{
		ID: "a", Repo: "gitops", File: "apps.yaml", Line: 4, Kind: "image", Name: "getmeili/meilisearch",
		Current: "latest", Latest: "v1.12.0", Type: "other", Floating: true, Notes: "## v1.12.0\nNouveautés <b>",
	}}); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/bumps", http.NoBody))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "getmeili/meilisearch") || !strings.Contains(body, "v1.12.0") || !strings.Contains(body, "épinglez-la") {
		t.Fatalf("page des versions (%d) : %s", rec.Code, body)
	}
	if strings.Contains(body, "<b>") {
		t.Fatal("les notes doivent être échappées")
	}
}

func TestGroupTargets(t *testing.T) {
	ts := []store.TargetSummary{
		{Target: store.Target{ID: "a/host", Kind: "host", Node: "a"}},
		{Target: store.Target{ID: "b/host", Kind: "host", Node: "b.vm1"}},
		{Target: store.Target{ID: "b/blog-web", Kind: "container", Node: "b.vm1", Project: "blog"}, Relevant: store.Counts{High: 2}},
		{Target: store.Target{ID: "a/blog-db", Kind: "container", Node: "a", Project: "blog"}, Relevant: store.Counts{Critical: 1}},
		{Target: store.Target{ID: "a/coredns", Kind: "container", Node: "a", Project: "Plateforme Kubernetes", Platform: true}},
		{Target: store.Target{ID: "a/x", Kind: "container", Node: "a"}},
		{Target: store.Target{ID: "a/app", Kind: "container", Node: "a", Project: "Api"}},
	}
	gs := groupTargets(ts)
	var titles []string
	for _, g := range gs {
		titles = append(titles, g.Title)
	}
	if got := strings.Join(titles, "|"); got != "Machines|Api|blog|Autres conteneurs|Plateforme" {
		t.Fatalf("groupes : %s", got)
	}
	blog := gs[2]
	if len(blog.Targets) != 2 || blog.Relevant.Critical != 1 || blog.Relevant.High != 2 || len(blog.Nodes) != 2 {
		t.Fatalf("projet blog : %+v", blog)
	}
}

// Une adresse inconnue, une cible retirée ou une faille inconnue donnent une page avec le dock
// et un chemin de retour ; un fragment ou un script reçoit toujours un 404 court.
func TestMissingPages(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	html := map[string]string{"Accept": "text/html"}
	for path, want := range map[string]string{
		"/nimporte-quoi":          "Page introuvable",
		"/targets/vps1%2Fdisparu": "Cette cible n'existe plus",
		"/vulns/GHSA-0000-0000":   "Faille inconnue",
	} {
		code, body, _ := get(t, h, "GET", path, html)
		if code != http.StatusNotFound || !strings.Contains(body, want) || !strings.Contains(body, `class="dock"`) {
			t.Errorf("%s : %d, page sans %q ou sans dock", path, code, want)
		}
	}
	if code, body, _ := get(t, h, "GET", "/nimporte-quoi", nil); code != http.StatusNotFound || strings.Contains(body, "<html") {
		t.Errorf("sans text/html : %d %q", code, body)
	}
}
