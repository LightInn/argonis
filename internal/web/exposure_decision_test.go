package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Issue 36 : la page de la cible pose ou retire « Pas exposée » (raison requise) et dit si la
// décision tient ; le geste « expose » offre aussi « faux positif » ; une base publiée sur des
// nœuds sans adresse publique est « à vérifier » avec ses adresses.
func TestExposureDecisionFromDashboard(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.SyncTargets(ctx, "k3s1", []store.Target{{ID: "k3s1/host", Kind: store.KindHost, Name: "k3s1", Source: "host:k3s1", Addresses: []string{"10.10.0.11"}}, {
		ID: "k3s1/pod:mongo", Kind: store.KindContainer, Name: "data/mongo", Image: "mongo:7", State: "running",
		PublicPorts: []string{"0.0.0.0:30017->27017/tcp"}, Addresses: []string{"10.10.0.11", "fd42:abcd::11"},
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Namespace: "data", Workload: "StatefulSet/mongo"},
	}}, ""); err != nil {
		t.Fatal(err)
	}
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	page := func() string {
		t.Helper()
		code, body, _ := get(t, h, "GET", "/targets/k3s1%2Fpod:mongo", nil)
		if code != http.StatusOK {
			t.Fatalf("page : %d", code)
		}
		return body
	}
	body := page()
	for _, w := range []string{"publié par Kubernetes sur des adresses privées seulement", "10.10.0.11, fd42:abcd::11", `hx-post="/targets/k3s1%2Fpod:mongo/exposure"`, "Pas exposée"} {
		if !strings.Contains(body, w) {
			t.Errorf("%q absent de la page", w)
		}
	}
	gestes := getGestes(t, h, "/correctifs")
	if !strings.Contains(gestes, `<option value="false_positive">`) {
		t.Error("le geste « Vérifier » n'offre pas « faux positif »")
	}

	path := "/targets/k3s1%2Fpod:mongo/exposure"
	if w := post(t, h, path, url.Values{"exposed": {"0"}, "note": {"pont privé"}}, false); w.Code != http.StatusForbidden {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	if w := post(t, h, path, url.Values{"exposed": {"0"}}, true); w.Code != 200 || !strings.Contains(w.Body.String(), "Indiquez pourquoi") {
		t.Errorf("sans raison : %d %s", w.Code, w.Body.String())
	}
	if w := post(t, h, path, url.Values{"exposed": {"0"}, "note": {"pont privé d'Incus"}}, true); w.Code != http.StatusNoContent || w.Header().Get("HX-Refresh") != "true" {
		t.Fatalf("décision : %d %s", w.Code, w.Body.String())
	}
	if body := page(); !strings.Contains(body, "pont privé d&#39;Incus") || !strings.Contains(body, "Retirer") {
		t.Errorf("décision absente de la page")
	}
	if ts, _ := st.TargetSummary(ctx, "k3s1/pod:mongo"); ts.NotExposed == nil {
		t.Error("décision non enregistrée")
	}
	if w := post(t, h, path, url.Values{"exposed": {"1"}}, true); w.Code != http.StatusNoContent {
		t.Fatalf("retrait : %d %s", w.Code, w.Body.String())
	}
	if ts, _ := st.TargetSummary(ctx, "k3s1/pod:mongo"); ts.NotExposed != nil {
		t.Error("décision non retirée")
	}
	if w := post(t, h, "/targets/k3s1%2Fpod:inconnu/exposure", url.Values{"exposed": {"0"}, "note": {"x"}}, true); w.Code != http.StatusBadRequest {
		t.Errorf("cible inconnue : %d", w.Code)
	}
}

// QA 10 : avec le chart seul (aucune cible hôte pour le nœud), un pod publié sur des adresses
// privées garde le bonus, mais la page des failles ne l'affirme pas exposé : « exposée ? », et
// la raison « exposed » est une hypothèse, cohérente avec le geste « Vérifier ».
func TestExposureUnsureFromDashboard(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.ReplacePackages(ctx, "image:mongo", []store.Pkg{{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncTargets(ctx, "prod", []store.Target{{
		ID: "prod/pod:mongo", Kind: store.KindContainer, Name: "data/mongo", Image: "mongo:7", Source: "image:mongo", State: "running", Own: true,
		PublicPorts: []string{"0.0.0.0:30017->27017/tcp"}, Addresses: []string{"172.31.5.10"},
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Namespace: "data", Workload: "StatefulSet/mongo"},
	}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertVuln(ctx, store.Vuln{ID: "SSL-1", Severity: "HIGH", Score: 7.5}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1"}, []store.PkgVuln{{VulnID: "SSL-1", Fixed: "3.0.15-1"}}); err != nil {
		t.Fatal(err)
	}
	srv, _ := New(st, "", "test")
	code, body, _ := get(t, srv.Handler(), "GET", "/failles", nil)
	if code != http.StatusOK {
		t.Fatalf("page : %d", code)
	}
	for _, w := range []string{"exposée ?", "Peut être joignable de l&#39;extérieur : port publié, aucune adresse publique lue, à vérifier."} {
		if !strings.Contains(body, w) {
			t.Errorf("%q absent de la page", w)
		}
	}
	for _, w := range []string{`<span class="exposed small">exposée</span>`, "La cible est joignable de l&#39;extérieur."} {
		if strings.Contains(body, w) {
			t.Errorf("%q affirmé sur la page", w)
		}
	}
	// QA 11 : Projets et l'en-tête de la cible disent la même chose que Failles.
	for _, path := range []string{"/projets", "/targets/prod%2Fpod:mongo"} {
		code, body, _ := get(t, srv.Handler(), "GET", path, nil)
		if code != http.StatusOK {
			t.Fatalf("%s : %d", path, code)
		}
		if !strings.Contains(body, "exposée ?") || strings.Contains(body, `class="exposed`) {
			t.Errorf("%s : exposition supposée affirmée ou absente", path)
		}
	}
}

// QA 11 : une cible sûrement exposée (adresse publique) reste « exposée » sur Projets et dans
// l'en-tête de sa page ; un port publié sans exposition (déclarée interne) n'y est pas « exposée ».
func TestExposedLabelOnProjectsAndTarget(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.SyncTargets(ctx, "srv-a", []store.Target{
		{ID: "srv-a/host", Kind: store.KindHost, Name: "srv-a", Source: "host:srv-a", Addresses: []string{"203.0.113.10"}},
		{ID: "srv-a/container:web", Kind: store.KindContainer, Name: "web", Image: "nginx:1.27", State: "running", PublicPorts: []string{"0.0.0.0:443->443/tcp"}},
	}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncTargets(ctx, "srv-b", []store.Target{
		{ID: "srv-b/container:api", Kind: store.KindContainer, Name: "api", Image: "nginx:1.27", State: "running", PublicPorts: []string{"0.0.0.0:8080->80/tcp"}},
	}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPlacement(ctx, []string{"srv-b/container:api"}, "", store.LabelInternal); err != nil {
		t.Fatal(err)
	}
	h := func() http.Handler { srv, _ := New(st, "", "test"); return srv.Handler() }()
	_, body, _ := get(t, h, "GET", "/targets/srv-a%2Fcontainer:web", nil)
	if !strings.Contains(body, `<span class="exposed">exposée : 0.0.0.0:443-&gt;443/tcp</span>`) {
		t.Error("cible exposée : en-tête sans « exposée »")
	}
	_, body, _ = get(t, h, "GET", "/targets/srv-b%2Fcontainer:api", nil)
	if strings.Contains(body, "exposée") && strings.Contains(body, `class="exposed`) || !strings.Contains(body, "ports publiés : 0.0.0.0:8080") {
		t.Error("cible déclarée interne : dite exposée")
	}
	_, body, _ = get(t, h, "GET", "/projets?vue=groupes", nil)
	if strings.Count(body, `<span class="exposed small"`) != 1 || !strings.Contains(body, ">ports publiés</span>") {
		t.Errorf("Projets : une cible exposée et une interne attendues")
	}
}
