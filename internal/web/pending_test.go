package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// Premier calcul des constats pas fini : une page « calcul en cours » rechargée par le
// navigateur, pas une erreur ni une requête qui attend.
func TestPendingPage(t *testing.T) {
	srv, _ := authServer(t, "", false)
	rec := httptest.NewRecorder()
	srv.fail(rec, store.ErrSnapshotPending)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Refresh") == "" || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	if !strings.Contains(rec.Body.String(), "Calcul des constats en cours") {
		t.Fatalf("page : %s", rec.Body.String())
	}
}
