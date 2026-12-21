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
