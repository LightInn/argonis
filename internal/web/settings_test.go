package web

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

func TestSettingsSaveAndNeverEchoSecrets(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.3.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Refusé sans l'en-tête htmx (pas de requête fabriquée par un autre site).
	if w := post(t, h, "/parametres", url.Values{"group": {"alerts"}, "alerts.min": {"haute"}}, false); w.Code != http.StatusForbidden {
		t.Fatalf("sans htmx : %d", w.Code)
	}

	w := post(t, h, "/parametres", url.Values{"group": {"alerts"}, "alerts.min": {"moyenne"}, "alerts.dashboard_url": {"https://argonis.exemple.fr/"}}, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Réglages enregistrés") {
		t.Fatalf("enregistrement : %d %s", w.Code, w.Body.String())
	}
	v, _ := settings.Load(context.Background(), st)
	if v["alerts.min"] != "moyenne" || v["alerts.dashboard_url"] != "https://argonis.exemple.fr" {
		t.Errorf("stocké : %v", v)
	}
	if !strings.Contains(w.Body.String(), `value="https://argonis.exemple.fr"`) || !strings.Contains(w.Body.String(), "modifié ici") {
		t.Error("la nouvelle valeur doit apparaître tout de suite")
	}

	// Rien ne change : pas d'écriture inutile.
	w = post(t, h, "/parametres", url.Values{"group": {"alerts"}, "alerts.min": {"moyenne"}}, true)
	if !strings.Contains(w.Body.String(), "Rien à enregistrer") {
		t.Errorf("aucun changement : %s", w.Body.String())
	}

	// Valeur invalide : message d'erreur, rien d'enregistré.
	w = post(t, h, "/parametres", url.Values{"group": {"scan"}, "scan.interval": {"10s"}}, true)
	if !strings.Contains(w.Body.String(), "au moins 1 minute") {
		t.Errorf("erreur attendue : %s", w.Body.String())
	}

	// Une destination d'alerte contient un secret : jamais réaffichée.
	secret := "https://discord.com/api/webhooks/123456/TOP-SECRET-TOKEN"
	w = post(t, h, "/parametres/destinations/add", url.Values{"url": {secret}}, true)
	body := w.Body.String()
	if w.Code != 200 || strings.Contains(body, "TOP-SECRET-TOKEN") || !strings.Contains(body, "discord.com") {
		t.Fatalf("ajout : %d %s", w.Code, body)
	}
	for _, path := range []string{"/parametres", "/parametres?tab=alerts"} {
		if _, b, _ := get(t, h, "GET", path, nil); strings.Contains(b, "TOP-SECRET-TOKEN") {
			t.Errorf("%s : secret exposé", path)
		}
	}
	if w = post(t, h, "/parametres/destinations/add", url.Values{"url": {"pas une adresse"}}, true); !strings.Contains(w.Body.String(), "webhook invalide") {
		t.Errorf("adresse invalide : %s", w.Body.String())
	}

	// Test d'envoi demandé au collecteur.
	post(t, h, "/parametres/destinations/test", url.Values{}, true)
	if req, _ := st.Meta(context.Background(), store.MetaNotifyTest); req == "" {
		t.Error("le test d'alerte n'a pas été demandé")
	}

	// Retrait.
	w = post(t, h, "/parametres/destinations/drop", url.Values{"index": {"0"}}, true)
	if strings.Contains(w.Body.String(), "discord.com") && strings.Contains(w.Body.String(), "<li><b>discord") {
		t.Errorf("destination non retirée : %s", w.Body.String())
	}
	if v, _ = settings.Load(context.Background(), st); v["alerts.webhooks"] != "" {
		t.Errorf("liste attendue vide : %q", v["alerts.webhooks"])
	}
}

func TestSettingsTabsRender(t *testing.T) {
	srv, err := New(seed(t), "", "0.3.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for _, tab := range []string{"alerts", "connectors", "scan", "cluster", "updates", "inconnu"} {
		if code, body, _ := get(t, h, "GET", "/parametres?tab="+tab, nil); code != 200 || !strings.Contains(body, `class="subtabs"`) {
			t.Errorf("onglet %s : %d", tab, code)
		}
	}
	_, body, _ := get(t, h, "GET", "/parametres?tab=updates", nil)
	if !strings.Contains(body, "Journal des changements") || !strings.Contains(body, "Installer automatiquement") {
		t.Error("onglet mises à jour incomplet")
	}
	_, body, _ = get(t, h, "GET", "/parametres?tab=cluster", nil)
	if !strings.Contains(body, "Machines") || !strings.Contains(body, "Appareils") {
		t.Error("onglet cluster incomplet")
	}
	// Le lien des alertes « machine muette » déjà envoyées ouvre le même onglet.
	_, body, _ = get(t, h, "GET", "/parametres?tab=machines", nil)
	if !strings.Contains(body, "Appareils") {
		t.Error("tab=machines n'ouvre pas l'onglet Machines")
	}
}

func TestOverviewAndFindingsByNewness(t *testing.T) {
	srv, err := New(seed(t), "", "0.3.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", "/", nil)
	if !strings.Contains(body, "Mettre à jour") || !strings.Contains(body, "Mon &lt;blog&gt;") {
		t.Errorf("vue d'ensemble : plan d'action incomplet")
	}
	// le plan complet, avec le dépôt de chaque projet, est sur Correctifs
	if b := getGestes(t, h, "/correctifs"); !strings.Contains(b, `href="https://github.com/me/blog/tree/main"`) || !strings.Contains(b, "Mon &lt;blog&gt;") {
		t.Errorf("correctifs : plan d'action incomplet")
	}
	if _, b, _ := get(t, h, "GET", "/failles?since=1", nil); !strings.Contains(b, "CVE-2026-1111") || !strings.Contains(b, `name="f" value="age:max:1"`) {
		t.Error("filtre « nouvelles failles »")
	}
	if _, b, _ := get(t, h, "GET", "/findings?since=0", nil); !strings.Contains(b, "CVE-2026-1111") {
		t.Error("since=0 ne filtre pas")
	}
}

func TestConnectorTestDepositsRequest(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.6.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	ctx := context.Background()
	if w := post(t, h, "/parametres/connecteur/test", url.Values{}, false); w.Code != http.StatusForbidden {
		t.Fatalf("sans htmx : %d", w.Code)
	}
	if req, _ := st.Meta(ctx, store.MetaConnTest); req != "" {
		t.Fatal("rien ne doit être demandé sans l'en-tête htmx")
	}
	w := post(t, h, "/parametres/connecteur/test", url.Values{}, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Test du connecteur demandé") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if req, _ := st.Meta(ctx, store.MetaConnTest); req == "" {
		t.Fatal("test non demandé")
	}
	// Le collecteur a pris la demande ; le résultat s'affiche par dépôt.
	_, _ = st.TakeMeta(ctx, store.MetaConnTest)
	_ = st.SetMeta(ctx, store.MetaConnTestRes, `{"at":"2026-12-16T10:00:00Z","ok":false,"message":"au moins un dépôt n'est pas lisible","repos":[{"name":"infra","ok":true,"message":"o/infra lisible"},{"name":"prive","ok":false,"message":"dépôt introuvable ou jeton sans accès (404)"}],"prs":3}`)
	_, body, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	for _, want := range []string{"infra", "prive", "dépôt introuvable ou jeton sans accès", "3 PR"} {
		if !strings.Contains(body, want) {
			t.Errorf("la page doit afficher %q", want)
		}
	}
}

// Les listes (dépôts, règles, flux…) s'éditent élément par élément : ajouter, retirer. Avant, le
// formulaire les ignorait en silence et l'écran redevenait vide au clic sur « Enregistrer ».
func TestSettingsListEditor(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.6.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	load := func() settings.Values { v, _ := settings.Load(context.Background(), st); return v }
	const repo = "infra=https://github.com/rhyzom-io/infra.git@main"

	if w := post(t, h, "/parametres/liste/add", url.Values{"key": {"connectors.repos"}, "value": {repo}}, false); w.Code != http.StatusForbidden {
		t.Fatalf("sans htmx : %d", w.Code)
	}
	w := post(t, h, "/parametres/liste/add", url.Values{"key": {"connectors.repos"}, "value": {repo}}, true)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "Dépôt ajouté") || !strings.Contains(body, "rhyzom-io/infra.git") {
		t.Fatalf("ajout : %d %s", w.Code, body)
	}
	if load()["connectors.repos"] != repo {
		t.Errorf("stocké : %q", load()["connectors.repos"])
	}
	// Plus de champ d'une ligne pour une liste.
	for _, k := range []string{"connectors.repos", "connectors.repo_map", "watch.feeds"} {
		if strings.Contains(body, `name="`+k+`" `) && strings.Contains(body, `type="text" name="`+k+`"`) {
			t.Errorf("%s est encore un champ texte simple", k)
		}
	}

	// Une valeur invalide est refusée avec une explication, rien n'est enregistré.
	w = post(t, h, "/parametres/liste/add", url.Values{"key": {"connectors.repos"}, "value": {"pas un dépôt"}}, true)
	if !strings.Contains(w.Body.String(), "notice bad") || load()["connectors.repos"] != repo {
		t.Errorf("valeur invalide : %s / %q", w.Body.String(), load()["connectors.repos"])
	}
	// Les secrets (destinations d'alerte) gardent leur circuit dédié ; une clé inconnue est refusée.
	for _, k := range []string{"alerts.webhooks", "connectors.nope", "scan.interval"} {
		if w = post(t, h, "/parametres/liste/add", url.Values{"key": {k}, "value": {"x"}}, true); w.Code != http.StatusBadRequest {
			t.Errorf("%s : %d", k, w.Code)
		}
	}

	post(t, h, "/parametres/liste/add", url.Values{"key": {"connectors.repos"}, "value": {"calebasse=https://github.com/rhyzom-io/calebasse.git@main"}}, true)
	w = post(t, h, "/parametres/liste/drop", url.Values{"key": {"connectors.repos"}, "index": {"0"}}, true)
	if strings.Contains(w.Body.String(), "rhyzom-io/infra.git") || load()["connectors.repos"] != "calebasse=https://github.com/rhyzom-io/calebasse.git@main" {
		t.Errorf("retrait : %q", load()["connectors.repos"])
	}

	// Le jeton s'enregistre depuis son formulaire et n'est jamais réaffiché.
	w = post(t, h, "/parametres", url.Values{"group": {"connectors"}, "connectors.github_token": {"ghp_TOP-SECRET-TOKEN"}}, true)
	// essai immédiat : la liste des dépôts du jeton est demandée, le panneau l'attend
	if !strings.Contains(w.Body.String(), "Jeton enregistré : Argonis lit vos dépôts") || strings.Contains(w.Body.String(), "ghp_TOP-SECRET-TOKEN") ||
		!st.RepoCatalog(context.Background()).Pending {
		t.Errorf("jeton : %s", w.Body.String())
	}
	if load()["connectors.github_token"] != "ghp_TOP-SECRET-TOKEN" {
		t.Error("jeton non enregistré")
	}
	if _, b, _ := get(t, h, "GET", "/parametres?tab=connectors", nil); strings.Contains(b, "ghp_TOP-SECRET-TOKEN") || !strings.Contains(b, "calebasse") {
		t.Error("la page doit montrer les dépôts et jamais le jeton")
	}
}

func TestOverviewListsRecentPatches(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.7.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if _, b, _ := get(t, h, "GET", "/", nil); strings.Contains(b, "Correctifs devenus disponibles") {
		t.Error("section affichée sans correctif")
	}
	now := time.Now()
	if err := st.AppendPatchLog(context.Background(), now, []store.PatchEvent{{At: now, Kind: "vuln", Subject: "Mon <blog>", Summary: "2 failles deviennent corrigeables : lodash → 4.17.21"}}); err != nil {
		t.Fatal(err)
	}
	_, b, _ := get(t, h, "GET", "/", nil)
	if !strings.Contains(b, "Correctifs devenus disponibles") || !strings.Contains(b, "lodash → 4.17.21") || !strings.Contains(b, "Mon &lt;blog&gt;") {
		t.Error("correctif absent de la vue d'ensemble")
	}
}

// Trois champs de la forge modifiés ici : une seule ligne « modifié ici » sous le formulaire,
// qui les ramène ensemble à leur valeur d'origine.
func TestSettingsResetOncePerForm(t *testing.T) {
	st := seed(t)
	s, _ := New(st, "", "test")
	h := s.Handler()
	form := url.Values{"group": {"connectors"}, "connectors.forge": {"forgejo"}, "connectors.forge_url": {"https://forge.exemple.org"}, "connectors.forge_token": {"jeton-essai"}}
	body := post(t, h, "/parametres", form, true).Body.String()
	if n := strings.Count(body, "modifié ici"); n != 1 || !strings.Contains(body, "revenir aux valeurs d'origine") {
		t.Fatalf("%d lignes « modifié ici » pour trois champs de la forge:\n%s", n, body)
	}
	for _, k := range []string{"connectors.forge", "connectors.forge_url", "connectors.forge_token"} {
		if !strings.Contains(body, `name="reset" value="`+k+`"`) {
			t.Errorf("%s n'est pas ramené par la ligne commune", k)
		}
	}
	form = url.Values{"group": {"connectors"}, "reset": {"connectors.forge", "connectors.forge_url", "connectors.forge_token"}}
	if body = post(t, h, "/parametres", form, true).Body.String(); strings.Contains(body, "modifié ici") {
		t.Fatalf("les trois champs devaient revenir à leur valeur d'origine:\n%s", body)
	}
}

// « Revenir à la valeur d'origine » oublie le réglage : la valeur de l'environnement revient.
func TestSettingsResetLink(t *testing.T) {
	st := seed(t)
	s, _ := New(st, "", "test")
	h := s.Handler()
	form := url.Values{"group": {"updates"}, "updates.auto": {"true"}}
	if w := post(t, h, "/parametres", form, true); !strings.Contains(w.Body.String(), "revenir à la valeur d'origine") {
		t.Fatalf("un réglage modifié doit proposer le retour:\n%s", w.Body.String())
	}
	form = url.Values{"group": {"updates"}, "updates.auto": {"true"}, "reset": {"updates.auto"}}
	body := post(t, h, "/parametres", form, true).Body.String()
	if strings.Contains(body, "modifié ici") || strings.Contains(body, `name="updates.auto" value="true" checked`) {
		t.Fatalf("le réglage devait revenir à sa valeur d'origine:\n%s", body)
	}
}

// Réglages › Alertes : l'interrupteur obsolète (sans effet) n'est plus à l'écran, et le seuil
// d'intrusion se dit en une ligne ; le détail est dans docs/intrusions.md.
func TestAlertsTabIsShort(t *testing.T) {
	st := seed(t)
	s, _ := New(st, "", "test")
	_, body, _ := get(t, s.Handler(), "GET", "/parametres?tab=alerts", nil)
	if strings.Contains(body, "alerts.patch") || strings.Contains(body, "obsolète") || strings.Contains(body, "Sans effet") {
		t.Error("l'interrupteur obsolète est encore affiché")
	}
	f, ok := settings.Lookup("intrusion.alert_min")
	if !ok || len([]rune(f.Help)) > 160 || !strings.Contains(body, html.EscapeString(f.Help)) {
		t.Errorf("seuil d'intrusion : %d caractères d'aide", len([]rune(f.Help)))
	}
}

// Aucun « (s) » dans ce que l'interface écrit : « 1 destination », « 2 destinations ». Dans le
// Go et le JavaScript, les chaînes ; dans les gabarits, tout le texte. La page Failles a encore
// « jour(s) » : une autre session la tient.
func TestNoParenthesizedPlurals(t *testing.T) {
	inGo := regexp.MustCompile(`"[^"\n]*\p{L}\(s\)[^"\n]*"`)
	inPage := regexp.MustCompile(`\p{L}\(s\)`)
	dirs := []string{".", "templates", "static", "../collector", "../store", "../notify", "../bump", "../check", "../../cmd/argonis"}
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*"))
		for _, f := range files {
			re := inPage
			switch {
			case strings.HasSuffix(f, "_test.go"), strings.HasSuffix(f, "failles.html"), strings.HasSuffix(f, ".min.js"):
				continue
			case strings.HasSuffix(f, ".go"), strings.HasSuffix(f, ".js"): // les chaînes seulement
				re = inGo
			case !strings.HasSuffix(f, ".html"):
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(l), "//") {
					continue
				}
				for _, m := range re.FindAllString(l, -1) {
					if !strings.Contains(m, "http(s)") {
						t.Errorf("%s : %s", f, m)
					}
				}
			}
		}
	}
}
