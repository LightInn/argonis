package web

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Une erreur de gabarit donne une erreur 500, pas une page tronquée servie en 200.
func TestRenderErrorIs500(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.render(rec, "partials", "openpr", 42) // .State sur un entier : erreur au rendu
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "act-openpr") {
		t.Fatalf("rendu en échec : %d\n%s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	srv.render(rec, "partials", "openpr", openPRView{State: "error", Message: "non"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "act-openpr") || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("rendu : %d %v\n%s", rec.Code, rec.Header(), rec.Body)
	}
}
