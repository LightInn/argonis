package web

import (
	"context"
	"net/http"
	"net/http/httptest"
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

	// Passer une étape : elle disparaît, et reste possible dans les Réglages.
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
	if card, acts := strings.Index(b, `id="onboarding"`), strings.Index(b, `class="flist t-actions"`); card < 0 || acts < 0 || card > acts {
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
	if card, now := strings.Index(b, `id="onboarding"`), strings.Index(b, `"c-partie">Urgent<`); card < 0 || now < 0 || card < now {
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

// L'adresse du dashboard : une adresse en clair (http://IP, cas réel d'un serveur sans domaine)
// est proposée et acceptée, mais la carte dit qu'elle est en clair ; un domaine en HTTPS déjà
// connu (celui d'une passkey) passe devant.
func TestOnboardingAddressInClear(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if err := st.SetMeta(ctx, metaOnboardingSkipped, "alerts"); err != nil {
		t.Fatal(err)
	}
	const warn = "En clair : les liens des alertes le seront aussi"
	page := func(host string) string {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", http.NoBody)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Body.String()
	}

	b := page("203.0.113.5:8484")
	if !strings.Contains(b, `value="http://203.0.113.5:8484"`) || !strings.Contains(b, warn) {
		t.Errorf("http://IP : proposée, et dite en clair : %s", b)
	}
	if b := page("localhost:8484"); !strings.Contains(b, `value="http://localhost:8484"`) || strings.Contains(b, warn) {
		t.Error("localhost (tunnel SSH) : pas en clair sur le réseau")
	}
	// Derrière un proxy de confiance (l'en-tête d'un autre client est retiré plus haut).
	viaProxy := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://argonis.exemple.fr/", http.NoBody)
	viaProxy.Header.Set("X-Forwarded-Proto", "https")
	if got := srv.dashboardGuess(viaProxy); got != "https://argonis.exemple.fr" || inClear(got) {
		t.Errorf("HTTPS derrière un proxy : proposée telle quelle (%s)", got)
	}

	// Une passkey enregistrée sur un domaine : ce domaine, en HTTPS, plutôt que l'adresse IP.
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://203.0.113.5:8484/", http.NoBody)
	if _, err := st.AddPasskey(ctx, store.Passkey{CredID: "c1", Name: "tunnel", RPID: "localhost", Credential: []byte("{}"), Role: store.RoleAdmin}, ""); err != nil {
		t.Fatal(err)
	}
	if got := srv.dashboardGuess(req); got != "http://203.0.113.5:8484" {
		t.Errorf("passkey sur localhost seulement : %s", got)
	}
	if _, err := st.AddPasskey(ctx, store.Passkey{CredID: "c2", Name: "domaine", RPID: "argonis.exemple.fr", Credential: []byte("{}"), Role: store.RoleAdmin}, ""); err != nil {
		t.Fatal(err)
	}
	if got := srv.dashboardGuess(req); got != "https://argonis.exemple.fr" || inClear(got) {
		t.Errorf("domaine connu : %s", got)
	}

	// Acceptée quand même, avec le même avertissement.
	w := post(t, h, "/bienvenue/address", url.Values{"value": {"http://203.0.113.5:8484"}}, true)
	if !strings.Contains(w.Body.String(), "en clair : les liens des alertes le seront aussi") {
		t.Errorf("adresse en clair enregistrée sans le dire : %s", w.Body.String())
	}
	if v, _ := settings.Load(ctx, st); v["alerts.dashboard_url"] != "http://203.0.113.5:8484" {
		t.Errorf("adresse en clair refusée : %v", v)
	}
}

// Par tunnel SSH, l'adresse ne s'ouvre que sur ce poste : la carte le dit en une phrase, propose
// localhost (où une passkey s'enregistre) plutôt que 127.0.0.1, et deux choix.
func TestOnboardingAddressLocal(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if err := st.SetMeta(ctx, metaOnboardingSkipped, "alerts"); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1:8484", "localhost:8484", "[::1]:8484"} {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", http.NoBody)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		b := rec.Body.String()
		for _, want := range []string{
			"<b>http://localhost:8484</b> : les liens des alertes ne s'ouvriront que sur ce poste.",
			`<input type="hidden" name="value" value="http://localhost:8484">`,
			`href="/parametres?tab=acces#domaine">Mettre un domaine</a>`, ">Garder ainsi</button>",
		} {
			if !strings.Contains(b, want) {
				t.Errorf("%s : carte sans %q", host, want)
			}
		}
		if strings.Contains(b, "C&#39;est elle") || strings.Contains(b, "127.0.0.1") {
			t.Errorf("%s : un seul choix « Garder ainsi », et localhost plutôt que l'adresse IP", host)
		}
	}
	if got := asLocalhost("http://203.0.113.5:8484"); got != "http://203.0.113.5:8484" {
		t.Errorf("une adresse publique reste telle quelle : %s", got)
	}
	w := post(t, h, "/bienvenue/address", url.Values{"value": {"http://localhost:8484"}}, true)
	if !strings.Contains(w.Body.String(), "ne s&#39;ouvriront que sur ce poste") {
		t.Errorf("enregistrée sans le redire : %s", w.Body.String())
	}
	// « Mettre un domaine » mène aux marches à suivre, présentes même sans exposition à signaler.
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://localhost:8484/parametres?tab=acces", http.NoBody)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `id="domaine"`) || !strings.Contains(rec.Body.String(), "Derrière Caddy, avec un domaine") {
		t.Error("la page Accès doit garder les marches à suivre d'un domaine (ancre #domaine)")
	}
}
