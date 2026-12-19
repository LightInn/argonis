package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

func post(t *testing.T, h http.Handler, path string, form url.Values, htmx bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if htmx {
		req.Header.Set("HX-Request", "true")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestTriageFromDashboard(t *testing.T) {
	st := seed(t)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	form := url.Values{"target": {"vps1/container:app123"}, "vuln": {"GHSA-aaaa-bbbb-cccc"}, "status": {"false_positive"}}

	if w := post(t, h, "/triage", form, false); w.Code != http.StatusForbidden {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	w := post(t, h, "/triage", form, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Indiquez pourquoi") {
		t.Errorf("sans justification : %d %s", w.Code, w.Body.String())
	}
	form.Set("note", "lodash <script> non chargé en production")
	w = post(t, h, "/triage", form, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "faux positif") || strings.Contains(w.Body.String(), "<script>") {
		t.Errorf("faux positif : %d %s", w.Code, w.Body.String())
	}
	fs, _ := st.Findings(context.Background(), store.FindingFilter{})
	if len(fs) != 0 {
		t.Errorf("faille toujours visible")
	}
	_, body, _ := get(t, h, "GET", "/failles?dismissed=1", nil)
	if !strings.Contains(body, "Prototype pollution") || !strings.Contains(body, "1 écartée") {
		t.Error("liste des écartées")
	}
	form.Set("status", "bidon")
	if w := post(t, h, "/triage", form, true); w.Code != http.StatusBadRequest {
		t.Errorf("statut inconnu : %d", w.Code)
	}

	w = post(t, h, "/targets/vps1%2Fcontainer:app123/criticality", url.Values{"criticality": {"critique"}}, true)
	if w.Code != http.StatusNoContent || w.Header().Get("HX-Refresh") != "true" {
		t.Errorf("criticité : %d", w.Code)
	}
	if c, _ := st.Criticality(context.Background(), "vps1/container:app123"); c != "critique" {
		t.Errorf("criticité enregistrée : %s", c)
	}
	if w := post(t, h, "/targets/vps1%2Fcontainer:app123/criticality", url.Values{"criticality": {"x"}}, true); w.Code != http.StatusBadRequest {
		t.Errorf("criticité invalide : %d", w.Code)
	}
}
