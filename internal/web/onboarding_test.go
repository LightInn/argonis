package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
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

// Avec de l'urgent, la carte attend après les gestes ; la vue d'un dossier et des réglages
// illisibles ne la montrent pas.
func TestOnboardingPlace(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/", nil)
	if card, acts := strings.Index(b, `id="onboarding"`), strings.Index(b, `class="act-rows"`); card < 0 || acts < 0 || card > acts {
		t.Errorf("rien d'urgent : la carte (%d) vient en tête, avant les gestes (%d)", card, acts)
	}
	// La faille devient exploitée (KEV) sur une cible exposée : un geste urgent.
	if err := st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-1111"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCriticality(ctx, "vps1/container:app123", store.CriticalityHigh); err != nil {
		t.Fatal(err)
	}
	_, b, _ = get(t, h, "GET", "/", nil)
	if card, now := strings.Index(b, `id="onboarding"`), strings.Index(b, ">Maintenant <"); card < 0 || now < 0 || card < now {
		t.Errorf("avec de l'urgent, la carte (%d) vient après les gestes urgents (%d)", card, now)
	}

	if err := st.SetFleetRules(ctx, "client-a=project:perso*", ""); err != nil {
		t.Fatal(err)
	}
	if _, b, _ := get(t, h, "GET", "/?dossier=client-a", nil); strings.Contains(b, `id="onboarding"`) {
		t.Error("vue d'un dossier : pas de carte d'installation")
	}
	if err := st.SetMeta(ctx, settings.MetaKey, "{illisible"); err != nil {
		t.Fatal(err)
	}
	if _, b, _ := get(t, h, "GET", "/?dossier=", nil); strings.Contains(b, `id="onboarding"`) {
		t.Error("réglages illisibles : pas de carte qui proposerait de les écraser")
	}
}

// Une session de lecture ne voit pas la carte : elle ne peut rien y régler.
func TestOnboardingHiddenFromReaders(t *testing.T) {
	srv, st := authServer(t, "", false)
	readerC := sessionClient(t, srv, st, store.RoleReader)
	adminC := sessionClient(t, srv, st, store.RoleAdmin)
	if b := adminC.do(http.MethodGet, "/", nil, nil).Body.String(); !strings.Contains(b, `id="onboarding"`) {
		t.Error("administrateur : la carte manque")
	}
	if b := readerC.do(http.MethodGet, "/", nil, nil).Body.String(); strings.Contains(b, `id="onboarding"`) {
		t.Error("lecture seule : pas de carte d'installation")
	}
}
