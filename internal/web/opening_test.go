package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Base pas encore ouverte : /healthz répond, le style est servi, toute page est l'attente.
func TestOpening(t *testing.T) {
	o, err := NewOpening("9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		o.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))
		return rec
	}
	if rec := get("/healthz"); rec.Code != http.StatusOK || rec.Header().Get("X-Argonis-State") != "ouverture" || rec.Header().Get("X-Argonis-Version") != "9.9.9" {
		t.Fatalf("healthz : %d %v", rec.Code, rec.Header())
	}
	if rec := get("/static/style.css"); rec.Code != http.StatusOK {
		t.Fatalf("style : %d", rec.Code)
	}
	for _, p := range []string{"/", "/failles", "/connexion"} {
		rec := get(p)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Refresh") == "" || !strings.Contains(rec.Body.String(), "Ouverture de la base") {
			t.Fatalf("%s : %d %v", p, rec.Code, rec.Header())
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s sans CSP", p)
		}
	}
	o.Failed("la base est tenue par une autre écriture", true, time.Now().Add(time.Second))
	if rec := get("/healthz"); rec.Header().Get("X-Argonis-State") != StateOpening {
		t.Fatalf("base tenue : %v", rec.Header())
	}
	o.Failed("accès à la base refusé", false, time.Now().Add(4*time.Second))
	if rec := get("/healthz"); rec.Header().Get("X-Argonis-State") != StateFailed {
		t.Fatalf("base inaccessible : %v", rec.Header())
	}
	if rec := get("/"); !strings.Contains(rec.Body.String(), "Dernier essai : accès à la base refusé") || !strings.Contains(rec.Body.String(), "Nouvel essai automatique dans") {
		t.Fatalf("cause absente : %s", rec.Body.String())
	}
	if rec := get("/healthz"); rec.Header().Get("X-Argonis-Cause") == "" {
		t.Fatal("cause absente de /healthz")
	}
}
