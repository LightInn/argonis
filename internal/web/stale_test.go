package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Une page servie avec un instantané en retard sur une écriture du dashboard se recharge
// d'elle-même ; les fragments htmx et les POST ne reçoivent pas l'en-tête.
func TestStalePageRefreshes(t *testing.T) {
	old := snapshotStale
	defer func() { snapshotStale = old }()
	stale := false
	snapshotStale = func(context.Context) bool { return stale }
	h := bounded(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stale = true // la lecture de la page a servi l'instantané d'avant
		_, _ = io.WriteString(w, "<p>page</p>")
	}))
	for _, tc := range []struct {
		method, hx, want string
	}{
		{http.MethodGet, "", "2"},
		{http.MethodGet, "true", ""},
		{http.MethodPost, "true", ""},
	} {
		stale = false
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), tc.method, "/", http.NoBody)
		if tc.hx != "" {
			req.Header.Set("HX-Request", tc.hx)
		}
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Refresh"); got != tc.want || rec.Body.String() != "<p>page</p>" {
			t.Errorf("%s hx=%q : Refresh %q, attendu %q", tc.method, tc.hx, got, tc.want)
		}
	}
	stale = false
	rec := httptest.NewRecorder()
	bounded(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })).
		ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody))
	if rec.Header().Get("Refresh") != "" {
		t.Error("instantané à jour : pas de rechargement")
	}
}
