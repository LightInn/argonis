package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// sessionClient ouvre, sans cérémonie, une session par une passkey du niveau role.
func sessionClient(t *testing.T, srv *Server, st *store.Store, role string) *client {
	t.Helper()
	p, err := st.AddPasskey(t.Context(), store.Passkey{CredID: "cred-" + role, Name: role, RPID: "localhost", Credential: []byte("{}"), Role: role}, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateWebSession(t.Context(), store.SessionPasskey, p.ID, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	srv.forgetPasskeys()
	c := newClient(t, srv.Handler())
	c.cookies[sessionCookie] = &http.Cookie{Name: sessionCookie, Value: tok}
	return c
}

// concrete : une adresse qui répond au motif d'une route.
func concrete(pattern string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	path = strings.ReplaceAll(path, "{$}", "")
	for _, p := range []string{"{id}", "{name}", "{kind}", "{action}"} {
		path = strings.ReplaceAll(path, p, "x")
	}
	return method, path
}

const readerRefusal = "action réservée à l'administrateur"

// Route par route : une session de lecture n'atteint que les routes de readerRoutes, et toutes
// les autres lui sont refusées par le serveur (403), écritures comprises ; une session
// d'administration n'est jamais refusée pour ce motif. Une route ajoutée sans être classée lui
// est fermée par défaut.
func TestReaderRoutes(t *testing.T) {
	srv, st := authServer(t, "", false)
	readerC := sessionClient(t, srv, st, store.RoleReader)
	adminC := sessionClient(t, srv, st, store.RoleAdmin)
	seen := map[string]bool{}
	for _, rt := range srv.routes() {
		seen[rt.pattern] = true
		if rt.pattern == "POST /deconnexion" { // ferme la session : vérifiée en dernier
			continue
		}
		method, path := concrete(rt.pattern)
		rec := readerC.do(method, path, nil, map[string]string{"Accept": "text/html"})
		refused := rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), readerRefusal)
		if readerRoutes[rt.pattern] == refused {
			t.Errorf("%s : lecture %d (ouverte attendue : %v)", rt.pattern, rec.Code, readerRoutes[rt.pattern])
		}
		if strings.HasPrefix(rt.pattern, "POST /sessions/") { // fermerait la session de lecture
			continue
		}
		if rec := adminC.do(method, path, nil, map[string]string{"Accept": "text/html"}); strings.Contains(rec.Body.String(), readerRefusal) {
			t.Errorf("%s : administrateur refusé comme lecteur", rt.pattern)
		}
	}
	for p := range readerRoutes {
		if !seen[p] {
			t.Errorf("readerRoutes : %s n'est pas une route", p)
		}
	}
	// Ni réglages, ni suivi, ni page d'accès ; les pages d'état s'ouvrent.
	for _, p := range []string{"GET /parametres", "GET /parametres/panel", "GET /passkeys", "GET /triage/form", "POST /triage", "POST /correctifs/decision", "POST /parametres", "GET /nodes", "GET /devices"} {
		if readerRoutes[p] {
			t.Errorf("%s ouverte en lecture", p)
		}
	}
	if rec := readerC.do(http.MethodGet, "/failles", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("failles en lecture : %d", rec.Code)
	}
	if rec := readerC.do(http.MethodPost, "/deconnexion", nil, nil); rec.Code != http.StatusNoContent || readerC.cookies[readerCookie] != nil {
		t.Errorf("déconnexion du lecteur : %d, marqueur %v", rec.Code, readerC.cookies[readerCookie])
	}
}

// Une passkey de lecture ne coupe pas le mot de passe du propriétaire et ne donne aucun droit
// de passkey (ajout sans code, révocation, invitation) ; une passkey d'administration invite.
func TestReaderPasskeyKeepsOwnerRights(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	srv.Fallback.DashboardURL = "https://localhost"
	readerC := sessionClient(t, srv, st, store.RoleReader)
	if !srv.passwordAllowed(t.Context()) {
		t.Fatal("une passkey de lecture a coupé le mot de passe")
	}
	if rec := readerC.do(http.MethodPost, "/passkeys/options", map[string]string{}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("ajout de passkey par un lecteur : %d", rec.Code)
	}
	adminC := sessionClient(t, srv, st, store.RoleAdmin)
	rec := adminC.do(http.MethodPost, "/passkeys/lecture", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Code d'invitation") {
		t.Fatalf("invitation : %d %s", rec.Code, rec.Body.String())
	}
	codes := 0
	for _, w := range strings.Fields(rec.Body.String()) {
		if c := strings.TrimSuffix(strings.TrimPrefix(w, `class="invite-code">`), "</code></p>"); c != w && len(c) == 19 {
			if role, ok, err := st.PasskeyCodeRole(t.Context(), c); err != nil || !ok || role != store.RoleReader {
				t.Errorf("code %s : %q %v %v", c, role, ok, err)
			}
			codes++
		}
	}
	if codes != 1 {
		t.Errorf("%d code(s) d'invitation affiché(s)", codes)
	}
	// L'invitation donne l'adresse de la page, celle pour laquelle vaudra la passkey du collègue.
	if body := rec.Body.String(); !strings.Contains(body, "<code>http://"+testHost+"/connexion</code>") || !strings.Contains(body, "par un tunnel SSH") {
		t.Errorf("invitation depuis localhost sans son adresse ni l'avertissement du tunnel : %s", body)
	}
	adminC.host = "argonis.exemple.fr"
	if body := adminC.do(http.MethodPost, "/passkeys/lecture", nil, nil).Body.String(); !strings.Contains(body, "<code>https://argonis.exemple.fr/connexion</code>") || strings.Contains(body, "par un tunnel SSH") {
		t.Errorf("invitation depuis le domaine : %s", body)
	}
}
