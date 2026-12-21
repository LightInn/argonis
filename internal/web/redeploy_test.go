package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

const deploySecret = "coolify-deploy-SECRET"

func enableRedeploy(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := settings.Apply(context.Background(), st, settings.BaseFromView(nil), settings.Change{Set: map[string]string{
		"connectors.coolify_url": "https://coolify.example.org", "connectors.coolify_token": "lecture",
		"connectors.coolify_deploy": "true", "connectors.coolify_deploy_token": deploySecret,
	}}); err != nil {
		t.Fatal(err)
	}
}

// form envoie un formulaire htmx avec les cookies de session du client.
func (c *client) form(path string, form url.Values) *httptest.ResponseRecorder {
	c.t.Helper()
	req := httptest.NewRequestWithContext(c.t.Context(), http.MethodPost, "http://"+c.host+path, strings.NewReader(form.Encode()))
	req.RemoteAddr = c.ip + ":5555"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	req.Header.Set("Origin", c.origin())
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec
}

// Désactivé par défaut : ni bouton, ni demande possible.
func TestRedeployDisabled(t *testing.T) {
	st, a := storetest.CoolifyApp(t)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", redeployURL(a.ID, "app123"), nil)
	if strings.TrimSpace(body) != "" {
		t.Errorf("fragment d'un redéploiement désactivé :\n%s", body)
	}
	rec := post(t, h, pathRedeploy, url.Values{"action": {a.ID}, "uuid": {"app123"}}, true)
	if !strings.Contains(rec.Body.String(), "désactivé") {
		t.Errorf("demande d'un redéploiement désactivé : %d %s", rec.Code, rec.Body)
	}
	if d, ok, _ := st.LastRedeploy(t.Context(), "app123"); ok {
		t.Errorf("aucune demande ne doit être déposée : %+v", d)
	}
	if rec := post(t, h, pathRedeploy, url.Values{"action": {a.ID}, "uuid": {"app123"}}, false); rec.Code != http.StatusForbidden {
		t.Errorf("sans HX-Request : %d", rec.Code)
	}
}

// Activé : le geste charge le bouton, dont la confirmation nomme la ressource ; la demande
// est notée avec qui l'a faite, son état s'affiche et se rafraîchit, le journal la montre.
func TestRedeployRequestFromGesture(t *testing.T) {
	st, a := storetest.CoolifyApp(t)
	enableRedeploy(t, st)
	srv, _ := New(st, "", "test")
	admin := sessionClient(t, srv, st, store.RoleAdmin)

	page := withGestes(t, func(p string) string { return admin.do("GET", p, nil, nil).Body.String() }, admin.do("GET", "/correctifs", nil, nil).Body.String())
	if !strings.Contains(page, `hx-get="`+strings.ReplaceAll(redeployURL(a.ID, "app123"), "&", "&amp;")+`"`) {
		t.Fatalf("le geste ne charge pas le bouton de redéploiement :\n%s", page)
	}
	frag := admin.do("GET", redeployURL(a.ID, "app123"), nil, nil).Body.String()
	for _, want := range []string{`hx-confirm="Redéployer « blog » dans Coolify ?`, "coupée le temps du redémarrage", `hx-post="/actions/redeploy"`, "Redéployer « blog » dans Coolify</button>"} {
		if !strings.Contains(frag, want) {
			t.Errorf("fragment sans %q :\n%s", want, frag)
		}
	}
	if strings.Contains(page+frag, deploySecret) {
		t.Fatal("le jeton de redéploiement sort dans la page")
	}

	rec := admin.form(pathRedeploy, url.Values{"action": {a.ID}, "uuid": {"app123"}})
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "Demande envoyée") || !strings.Contains(body, `hx-trigger="every 3s"`) || strings.Contains(body, "<button") {
		t.Fatalf("après la demande : %d\n%s", rec.Code, body)
	}
	d, ok, err := st.LastRedeploy(t.Context(), "app123")
	if err != nil || !ok || d.State != store.RedeployPending || d.Who != "passkey « admin » depuis 192.0.2.10" {
		t.Fatalf("demande notée : %+v %v", d, err)
	}
	if sig, _ := st.Meta(t.Context(), store.MetaRedeployRequest); sig == "" {
		t.Error("le collecteur n'est pas prévenu")
	}
	if body := admin.form(pathRedeploy, url.Values{"action": {a.ID}, "uuid": {"app123"}}).Body.String(); !strings.Contains(body, "déjà en cours") {
		t.Errorf("seconde demande :\n%s", body)
	}
	if body := admin.form(pathRedeploy, url.Values{"action": {a.ID}, "uuid": {"autre"}}).Body.String(); !strings.Contains(body, "Impossible") {
		t.Errorf("ressource inconnue :\n%s", body)
	}

	d.State, d.Message = store.RedeployOK, "Redéployé par Coolify."
	if err := st.SetRedeploy(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	frag = admin.do("GET", redeployURL(a.ID, "app123"), nil, nil).Body.String()
	if !strings.Contains(frag, "Redéployé par Coolify.") || strings.Contains(frag, "every 3s") || !strings.Contains(frag, "<button") {
		t.Errorf("après la fin :\n%s", frag)
	}
	panel := admin.do("GET", "/parametres/panel?tab=connectors", nil, nil).Body.String()
	if !strings.Contains(panel, "Journal des redéploiements") || !strings.Contains(panel, "passkey « admin »") || strings.Contains(panel, deploySecret) {
		t.Errorf("journal des réglages :\n%s", panel)
	}
}

// Une session de lecture ne voit pas le bouton et ne peut rien demander.
func TestRedeployNeverForReaders(t *testing.T) {
	st, a := storetest.CoolifyApp(t)
	enableRedeploy(t, st)
	srv, _ := New(st, "", "test")
	reader := sessionClient(t, srv, st, store.RoleReader)
	if rec := reader.do("GET", redeployURL(a.ID, "app123"), nil, nil); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "" {
		t.Errorf("fragment en lecture : %d\n%s", rec.Code, rec.Body)
	}
	if rec := reader.form(pathRedeploy, url.Values{"action": {a.ID}, "uuid": {"app123"}}); rec.Code != http.StatusForbidden {
		t.Errorf("demande en lecture : %d", rec.Code)
	}
	if _, ok, _ := st.LastRedeploy(t.Context(), "app123"); ok {
		t.Error("une session de lecture a déposé une demande")
	}
}

// Une demande que le collecteur n'a pas prise : on le dit au bout de 2 minutes, puis, expirée,
// le bouton revient.
func TestRedeployStaleAndExpired(t *testing.T) {
	srv, _ := New(storetest.Open(t), "", "test")
	old := store.Redeploy{State: store.RedeployPending, At: time.Now().Add(-store.RedeployExpire - time.Minute), Name: "blog", Who: "mot de passe"}
	for _, c := range []struct {
		v            redeployView
		want         string
		button, poll bool
	}{
		{redeployView{Name: "blog", Last: &old, Stale: true}, "expire au bout de 10 minutes", false, true},
		{redeployView{Name: "blog", Last: &old, Stale: true, Expired: true}, "Demande expirée", true, false},
	} {
		w := httptest.NewRecorder()
		srv.render(w, "partials", "redeploy", c.v)
		body := w.Body.String()
		if !strings.Contains(body, c.want) || strings.Contains(body, "<button") != c.button || strings.Contains(body, "every 3s") != c.poll {
			t.Errorf("%+v :\n%s", c.v, body)
		}
	}
}

// Dashboard ouvert sans connexion : pas de bouton, aucune demande ; on dit quoi configurer.
// Par le mot de passe en HTTP Basic, la demande passe et le journal le dit.
func TestRedeployNeedsIdentity(t *testing.T) {
	st, a := storetest.CoolifyApp(t)
	enableRedeploy(t, st)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", redeployURL(a.ID, "app123"), nil)
	if !strings.Contains(body, "configurez un mot de passe ou une passkey") || strings.Contains(body, "<button") {
		t.Errorf("fragment sans connexion :\n%s", body)
	}
	if body := post(t, h, pathRedeploy, url.Values{"action": {a.ID}, "uuid": {"app123"}}, true).Body.String(); !strings.Contains(body, "configurez") {
		t.Errorf("demande sans connexion :\n%s", body)
	}
	if d, ok, _ := st.LastRedeploy(t.Context(), "app123"); ok {
		t.Fatalf("demande déposée sans connexion : %+v", d)
	}

	srv, _ = New(st, "s3cret", "test")
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, pathRedeploy, strings.NewReader(url.Values{"action": {a.ID}, "uuid": {"app123"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	req.SetBasicAuth("argonis", "s3cret")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	d, ok, err := st.LastRedeploy(t.Context(), "app123")
	if err != nil || !ok || !strings.HasPrefix(d.Who, "mot de passe (HTTP Basic)") {
		t.Errorf("par HTTP Basic : %d %+v %v\n%s", w.Code, d, err, w.Body)
	}
}
