package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// /healthz ne lit pas la base : il répond même base fermée (ou toutes ses connexions prises).
func TestHealthzWithoutDatabase(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	h := srv.Handler()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", http.NoBody)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "inconnue"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("healthz base fermée : %d %q", rec.Code, rec.Body.String())
	}
}
