package web

import (
	"database/sql"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// Réglages ou passkeys illisibles : le propriétaire n'est jamais enfermé dehors sans
// explication. Sans aucune passkey, rien à protéger : le mot de passe continue de marcher. Avec
// une passkey, la fermeture tient, et /connexion dit la cause et la réparation, sans 500.
func TestUnreadableStateNeverLocksOutSilently(t *testing.T) {
	cases := []struct {
		name       string
		passkey    bool
		breakKeys  bool // la table des passkeys devient illisible
		password   bool // le mot de passe ouvre /failles
		status     int  // réponse de /connexion
		loginShows string
	}{
		{"réglages illisibles, sans passkey", false, false, true, http.StatusOK, "connexion par mot de passe"},
		{"réglages illisibles, avec passkey", true, false, false, http.StatusOK, "sudo argonis settings repair"},
		{"passkeys illisibles", false, true, false, http.StatusServiceUnavailable, "pas pu être lues"},
		{"réglages et passkeys illisibles", true, true, false, http.StatusServiceUnavailable, "pas pu être lues"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a.db")
			st, err := store.Open(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			srv, err := New(st, "secret", "test")
			if err != nil {
				t.Fatal(err)
			}
			h := srv.Handler()
			if tc.passkey {
				code, _, _ := st.CreatePasskeyCode(t.Context(), time.Minute)
				if s, out := newClient(t, h).enroll(newAuthenticator(t), code, "portable"); s != http.StatusOK {
					t.Fatalf("enregistrement : %d %v", s, out)
				}
			}
			if err := st.SetMeta(t.Context(), settings.MetaKey, "{illisible"); err != nil {
				t.Fatal(err)
			}
			if tc.breakKeys {
				breakTable(t, path, "passkeys")
			}
			srv.forgetPasskeys()

			for _, host := range []string{"192.0.2.1:8484", testHost} {
				c := newClient(t, h)
				c.host = host
				rec := c.do(http.MethodGet, "/failles", nil, basicHdr("secret"))
				if got := rec.Code == http.StatusOK; got != tc.password {
					t.Errorf("%s : mot de passe accepté = %v (HTTP %d), attendu %v", host, got, rec.Code, tc.password)
				}
				rec = c.page(pathLogin)
				if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.loginShows) {
					t.Errorf("%s : /connexion %d, attendu %d avec %q :\n%s", host, rec.Code, tc.status, tc.loginShows, rec.Body.String())
				}
			}
		})
	}
}

// breakTable rend une table illisible, par une seconde connexion à la base.
func breakTable(t *testing.T, path, table string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := db.ExecContext(t.Context(), "ALTER TABLE "+table+" RENAME TO "+table+"_cassee"); err != nil {
		t.Fatal(err)
	}
}

// Sous 127.0.0.1, ou avec localhost pour adresse déclarée, la page dit d'ouvrir
// http://localhost:<port>, jamais https://localhost.
func TestLoopbackPointsToLocalhost(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	h := srv.Handler()
	c := newClient(t, h)
	c.host = "127.0.0.1:9000"
	body := c.page(pathLogin).Body.String()
	if !strings.Contains(body, "http://localhost:9000") || strings.Contains(body, "https://localhost") {
		t.Errorf("127.0.0.1 : %s", body)
	}
	if _, err := settings.Apply(t.Context(), st, srv.Fallback, settings.Change{Set: map[string]string{"alerts.dashboard_url": "http://localhost:9000"}}); err != nil {
		t.Fatal(err)
	}
	c.host = "192.0.2.1:9000"
	body = c.page(pathLogin).Body.String()
	if !strings.Contains(body, "http://localhost:9000") || strings.Contains(body, "https://localhost") {
		t.Errorf("adresse déclarée localhost : %s", body)
	}
}

// « Gardée en secours par ARGONIS_PASSWORD_FALLBACK » seulement quand c'est ce réglage qui
// garde le mot de passe : une passkey localhost ne le coupe pas.
func TestRescueMentionOnlyWhenCut(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	srv.PasswordFallback = true
	h := srv.Handler()
	code, _, _ := st.CreatePasskeyCode(t.Context(), time.Minute)
	if s, out := newClient(t, h).enroll(newAuthenticator(t), code, "portable"); s != http.StatusOK {
		t.Fatalf("enregistrement : %d %v", s, out)
	}
	srv.forgetPasskeys()
	if body := newClient(t, h).page(pathLogin).Body.String(); strings.Contains(body, "gardée en secours") {
		t.Error("passkey localhost seule : le mot de passe est dit gardé en secours")
	}
}

// Les pages qui demandent une connexion ne restent pas dans le cache du navigateur ; les
// fichiers statiques, si.
func TestAuthenticatedPagesNotStored(t *testing.T) {
	srv, _ := authServer(t, "secret", false)
	c := newClient(t, srv.Handler())
	for _, p := range []string{"/", "/failles", "/parametres"} {
		if got := c.do(http.MethodGet, p, nil, basicHdr("secret")).Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s : Cache-Control %q", p, got)
		}
	}
	if got := c.page("/static/passkey.js").Header().Get("Cache-Control"); got == "no-store" {
		t.Errorf("fichier statique : Cache-Control %q", got)
	}
}
