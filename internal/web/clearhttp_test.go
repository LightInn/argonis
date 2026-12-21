package web

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/netlimit"
	"github.com/LightInn/argonis/internal/store"
)

const clearLine = "Ce dashboard est servi en clair"

// L'aperçu dit le dashboard en clair à qui l'ouvre en HTTP depuis Internet, et seulement à
// lui : ni en HTTPS (direct ou par un proxy de confiance qui le dit), ni en boucle locale
// (tunnel SSH), ni depuis un réseau privé. Le cas visé : un mot de passe, donc le défi HTTP
// Basic, et jamais la page de connexion qui l'aurait dit.
func TestClearWarningOnOverview(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	var err error
	if srv.TrustedProxies, err = netlimit.ParsePrefixes("172.16.0.0/12"); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	do := func(method, path, remote string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, path, http.NoBody)
		if form != nil {
			r = httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		r.RemoteAddr = remote
		r.SetBasicAuth("admin", "secret")
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	page := func(remote, proto string, secure bool) string {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
		r.SetBasicAuth("admin", "secret")
		r.RemoteAddr = remote
		if proto != "" { // un proxy dit le protocole et le visiteur, ici sur Internet
			r.Header.Set("X-Forwarded-Proto", proto)
			r.Header.Set("X-Forwarded-For", "203.0.113.9")
		}
		if secure {
			r.TLS = &tls.ConnectionState{}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s : %d", remote, w.Code)
		}
		return w.Body.String()
	}
	for _, c := range []struct {
		name, remote, proto string
		secure, want        bool
	}{
		{"IP publique en HTTP", "203.0.113.9:5000", "", false, true},
		{"proxy de confiance servi en HTTP", "172.18.0.5:5000", "http", false, true},
		{"TLS direct", "203.0.113.9:5000", "", true, false},
		{"proxy de confiance en HTTPS", "172.18.0.5:5000", "https", false, false},
		{"tunnel SSH (boucle locale)", "127.0.0.1:5000", "", false, false},
		{"réseau privé", "192.168.1.20:5000", "", false, false},
	} {
		if got := strings.Contains(page(c.remote, c.proto, c.secure), clearLine); got != c.want {
			t.Errorf("%s : avertissement %v, attendu %v", c.name, got, c.want)
		}
	}

	// Accepter : POST gardé par HX-Request, fermé aux sessions de lecture.
	form := url.Values{"accept": {"1"}}
	hx := map[string]string{"HX-Request": "true"}
	if w := do(http.MethodPost, pathClearAccept, "203.0.113.9:5000", form, nil); w.Code != http.StatusForbidden {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	if w := sessionClient(t, srv, st, store.RoleReader).do(http.MethodPost, pathClearAccept, nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("session de lecture : %d", w.Code)
	}
	if readerRoutes["POST "+pathClearAccept] {
		t.Error("l'acceptation est ouverte aux sessions de lecture")
	}
	if w := do(http.MethodPost, pathClearAccept, "203.0.113.9:5000", form, hx); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("accepter : %d %q", w.Code, w.Body)
	}
	if strings.Contains(page("203.0.113.9:5000", "", false), clearLine) {
		t.Error("accepté : l'aperçu ne doit plus le dire")
	}
	body := do(http.MethodGet, "/parametres?tab=acces", "203.0.113.9:5000", nil, nil).Body.String()
	if !strings.Contains(body, "Le dashboard en clair est accepté depuis le") || !strings.Contains(body, "Le signaler de nouveau") {
		t.Error("Réglages › Accès doit rappeler la décision")
	}

	// Revenir sur ce choix : l'avertissement revient.
	if w := do(http.MethodPost, pathClearAccept, "203.0.113.9:5000", url.Values{"accept": {"0"}}, hx); w.Code != http.StatusOK || w.Header().Get("HX-Refresh") != "true" {
		t.Fatalf("retirer : %d", w.Code)
	}
	if !strings.Contains(page("203.0.113.9:5000", "", false), clearLine) {
		t.Error("décision retirée : l'avertissement doit revenir")
	}
	if body = do(http.MethodGet, "/parametres?tab=acces", "203.0.113.9:5000", nil, nil).Body.String(); strings.Contains(body, "Le dashboard en clair est accepté") {
		t.Error("décision retirée : plus de rappel")
	}
}
