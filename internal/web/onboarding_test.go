package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/settings"
)

// Une installation neuve : une étape à la fois, dans l'ordre, chacune faisable sur la carte
// ou passable, et qui disparaît une fois faite. La page reste entière autour.
func TestOnboardingOneStepAtATime(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	page := func() string { _, b, _ := get(t, h, "GET", "/", nil); return b }

	b := page()
	if !strings.Contains(b, "Où vous prévenir ?") || !strings.Contains(b, "étape 1 sur 4") || strings.Contains(b, "L'adresse de ce dashboard") {
		t.Fatal("première étape : une destination d'alerte, et elle seule")
	}
	if !strings.Contains(b, "Ensuite : l&#39;adresse du dashboard, vos dépôts, le contrôle d&#39;intrusion.") {
		t.Error("les étapes suivantes sont nommées")
	}
	if !strings.Contains(b, "Tout ce qu'il y a à faire") {
		t.Error("la carte ne bloque pas la page")
	}

	// Une adresse refusée dit pourquoi ; une bonne passe à l'étape suivante et demande un essai.
	w := post(t, h, "/bienvenue/alerts", url.Values{"value": {"pas une adresse"}}, true)
	if !strings.Contains(w.Body.String(), `role="alert"`) || !strings.Contains(w.Body.String(), "Où vous prévenir ?") {
		t.Fatalf("adresse refusée : %s", w.Body.String())
	}
	w = post(t, h, "/bienvenue/alerts", url.Values{"value": {"https://ntfy.sh/argonis-essai-secret"}}, true)
	if !strings.Contains(w.Body.String(), "un message d&#39;essai y part") || !strings.Contains(w.Body.String(), "étape 2 sur 4") {
		t.Fatalf("destination : %s", w.Body.String())
	}
	if req, _ := st.Meta(ctx, "notify_test_request"); req == "" {
		t.Error("l'essai doit être demandé au collecteur")
	}
	if strings.Contains(w.Body.String(), "argonis-essai-secret") {
		t.Error("la destination ne doit pas être réaffichée")
	}

	// L'adresse du dashboard est devinée de la requête.
	if !strings.Contains(w.Body.String(), `value="http://example.com"`) {
		t.Errorf("adresse devinée : %s", w.Body.String())
	}
	w = post(t, h, "/bienvenue/address", url.Values{"value": {"https://argonis.exemple.fr"}}, true)
	if !strings.Contains(w.Body.String(), "Vos dépôts d'infrastructure") {
		t.Fatalf("adresse : %s", w.Body.String())
	}

	// Passer une étape : elle disparaît, et reste possible dans les Paramètres.
	w = post(t, h, "/bienvenue/skip", url.Values{"step": {"repos"}}, true)
	if !strings.Contains(w.Body.String(), "Étape passée") || !strings.Contains(w.Body.String(), "Contrôle d'intrusion") {
		t.Fatalf("passer : %s", w.Body.String())
	}
	w = post(t, h, "/bienvenue/skip", url.Values{"step": {"intrusion"}}, true)
	if !strings.Contains(w.Body.String(), "Installation terminée") {
		t.Fatalf("fin : %s", w.Body.String())
	}
	if strings.Contains(page(), `id="onboarding"`) {
		t.Error("tout est fait ou passé : plus de carte")
	}
	v, _ := settings.Load(ctx, st)
	if v["alerts.dashboard_url"] != "https://argonis.exemple.fr" || !strings.Contains(v["alerts.webhooks"], "ntfy.sh") {
		t.Errorf("réglages : %v", v)
	}

	// Sans HX-Request : refusé (garde CSRF).
	if w := post(t, h, "/bienvenue/skip", url.Values{"step": {"alerts"}}, false); w.Code == 200 {
		t.Error("POST sans HX-Request accepté")
	}
}

// Une installation déjà réglée par l'environnement ne voit pas la carte.
func TestOnboardingHiddenWhenDone(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetMeta(context.Background(), metaOnboardingSkipped, "alerts,address,repos,intrusion")
	_, b, _ := get(t, srv.Handler(), "GET", "/", nil)
	if strings.Contains(b, `id="onboarding"`) {
		t.Error("carte montrée alors que tout est passé")
	}
}
