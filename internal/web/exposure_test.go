package web

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/netlimit"
)

// L'exposition se lit sur la connexion : HTTP simple depuis Internet, depuis un réseau privé,
// HTTPS direct ou par un proxy de confiance, tunnel local ; puis l'écoute large.
func TestExposureOf(t *testing.T) {
	srv, _ := authServer(t, "secret", false)
	trusted, err := netlimit.ParsePrefixes("172.16.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	srv.TrustedProxies = trusted
	for _, c := range []struct {
		name, listen, remote, proto string
		tls                         bool
		want                        string
	}{
		{"IP publique en HTTP", "0.0.0.0:8484", "203.0.113.9:5000", "", false, exposedInternet},
		{"réseau local en HTTP", "0.0.0.0:8484", "192.168.1.20:5000", "", false, exposedPrivate},
		{"Tailscale en HTTP", "0.0.0.0:8484", "100.101.1.2:5000", "", false, exposedPrivate},
		{"tunnel SSH", "127.0.0.1:8484", "127.0.0.1:5000", "", false, ""},
		{"Caddy en HTTPS", "127.0.0.1:8484", "127.0.0.1:5000", "https", false, ""},
		{"Caddy servi en HTTP", "127.0.0.1:8484", "127.0.0.1:5000", "http", false, exposedInternet},
		{"Traefik de Coolify en HTTPS", "172.17.0.1:8484", "172.18.0.5:5000", "https", false, ""},
		{"proxy non déclaré", "0.0.0.0:8484", "10.0.1.5:5000", "https", false, exposedPrivate},
		{"proxy en HTTPS mais écoute large", "0.0.0.0:8484", "127.0.0.1:5000", "https", false, exposedListen},
		{"TLS direct", "0.0.0.0:8484", "203.0.113.9:5000", "", true, exposedListen},
		{"écoute sur IP publique", "203.0.113.1:8484", "127.0.0.1:5000", "", false, exposedListen},
	} {
		srv.Listen = c.listen
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/parametres", http.NoBody)
		r.RemoteAddr = c.remote
		if c.proto != "" {
			r.Header.Set("X-Forwarded-Proto", c.proto)
			r.Header.Set("X-Forwarded-For", "198.51.100.7")
		}
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		if got := srv.exposureOf(r).Text; got != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, got, c.want)
		}
	}
}

// La page Accès dit l'exposition et donne les marches à suivre ; la page de connexion avertit
// avant qu'un mot de passe soit tapé en clair.
func TestExposureShown(t *testing.T) {
	srv, _ := authServer(t, "secret", false)
	srv.Listen = "0.0.0.0:9000" // les marches à suivre reprennent le port choisi
	h := srv.Handler()
	c := newClient(t, h)
	c.host = "203.0.113.1:8484"
	rec := c.do(http.MethodGet, "/parametres?tab=acces", nil, basicHdr("secret"))
	body := rec.Body.String()
	for _, want := range []string{"joignable en clair depuis Internet", "ssh -L 9000:localhost:9000 root@203.0.113.1", "ARGONIS_LISTEN=127.0.0.1:9000", "reverse_proxy 127.0.0.1:9000", "host.docker.internal:9000"} {
		if !strings.Contains(body, want) {
			t.Errorf("page Accès sans %q (HTTP %d)", want, rec.Code)
		}
	}
	rec = c.do(http.MethodGet, "/connexion", nil, nil)
	if !strings.Contains(rec.Body.String(), "Cette page est en clair") {
		t.Error("la page de connexion n'avertit pas du mot de passe en clair")
	}
}
