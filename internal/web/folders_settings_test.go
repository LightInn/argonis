package web

import (
	"context"
	"encoding/base64"
	"maps"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// TestFleetRulesSettings : les règles de dossiers et d'étiquettes se règlent dans Réglages,
// onglet Dossiers, chacune avec ce qu'elle désigne ; Projets y mène.
func TestFleetRulesSettings(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	if _, body, _ := get(t, h, "GET", "/projets?vue=groupes", nil); !strings.Contains(body, `href="/parametres?tab=fleet">Réglages, Dossiers</a>`) {
		t.Error("Projets doit mener à l'onglet des règles")
	}
	_, body, _ := get(t, h, "GET", "/parametres?tab=fleet", nil)
	for _, want := range []string{
		`aria-current="page">Dossiers`, "Dossiers : règles", "Étiquettes : règles",
		`<input type="hidden" name="key" value="fleet.folders">`, `<input type="hidden" name="key" value="fleet.labels">`, "client-a=project:shop*",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("onglet Dossiers : %q absent", want)
		}
	}

	// Ajouter une règle l'enregistre ; elle dit ce qu'elle désigne.
	w := post(t, h, "/parametres/liste/add", url.Values{"key": {"fleet.folders"}, "value": {"client-a=project:perso*"}}, true)
	if w.Code != 200 {
		t.Fatalf("ajout : %d", w.Code)
	}
	if cur, _, err := settings.Snapshot(ctx, st, srv.Fallback); err != nil || value(cur, "fleet.folders") != "client-a=project:perso*" {
		t.Fatalf("règle non enregistrée : %v", err)
	}
	if body := w.Body.String(); !strings.Contains(body, "client-a=project:perso*") || !strings.Contains(body, "range 1 cible : Mon &lt;blog&gt; (vps1) (motif sur le projet Coolify, compose ou Kubernetes)") {
		t.Errorf("aperçu de la règle :\n%s", body)
	}
	// La règle vaut tout de suite, sans attendre que le collecteur relise les réglages.
	if _, body, _ := get(t, h, "GET", "/failles?dossier=client-a", nil); strings.Contains(body, "folder-missing") || !strings.Contains(body, "Dossier <b>client-a</b>") {
		t.Error("une règle ajoutée doit valoir dès la page suivante")
	}
	// L'état en Markdown renvoie à l'adresse réglée du dashboard, pas à celle de la requête.
	if _, err := settings.Save(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{"alerts.dashboard_url": "https://argonis.exemple.org"}}); err != nil {
		t.Fatal(err)
	}
	if _, body, _ := get(t, h, "GET", "/projets/etat.md", nil); !strings.Contains(body, "(https://argonis.exemple.org/correctifs)") {
		t.Errorf("lien de l'état en Markdown :\n%s", body)
	}
	// La saisie en cours dit aussi ce qu'elle désignerait.
	w = post(t, h, "/parametres/liste/check", url.Values{"key": {"fleet.labels"}, "value": {"env:prod=node:nulle-part"}}, true)
	if !strings.Contains(w.Body.String(), "ne désigne aucune cible pour l&#39;instant") {
		t.Errorf("vérification : %s", w.Body.String())
	}
	if w = post(t, h, "/parametres/liste/check", url.Values{"key": {"fleet.labels"}, "value": {"sans-egal"}}, true); !strings.Contains(w.Body.String(), "err-text") {
		t.Errorf("règle mal formée : %s", w.Body.String())
	}
}

// TestRulePreviewOrder : l'aperçu d'une règle dit ce qu'elle range à sa place dans la liste
// (une règle plus haute, ou un choix à la main, l'emporte), nomme les cibles comme Projets et dit
// sur quel champ portent ses motifs (QA passe 4, point 2).
func TestRulePreviewOrder(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if err := st.SyncTargets(ctx, "vps2", []store.Target{{ID: "vps2/container:db", Kind: "container", Name: "db", Image: "postgres:16", Source: "image:db", State: "running"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.Save(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{
		"fleet.folders": "Clients=project:perso*\nPerso=name:mon*\nBases=node:vps2",
		"fleet.labels":  "env:prod=project:perso*",
	}}); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/parametres?tab=fleet", nil)
	for _, want := range []string{
		"range 1 cible : Mon &lt;blog&gt; (vps1) (motif sur le projet Coolify, compose ou Kubernetes)",
		"range 0 cible : la seule qu&#39;elle désigne est déjà rangée par Clients (motif sur le nom d&#39;application Coolify ou de conteneur)",
		"marque 1 cible : Mon &lt;blog&gt; (vps1)", // une étiquette marque tout ce qu'elle désigne, quel que soit l'ordre
	} {
		if !strings.Contains(body, want) {
			t.Errorf("aperçu : %q absent", want)
		}
	}
	// Saisie : comme ajoutée en fin de liste.
	w := post(t, h, "/parametres/liste/check", url.Values{"key": {"fleet.folders"}, "value": {"Autre=*"}}, true)
	if !strings.Contains(w.Body.String(), "range 0 cible : les 2 qu&#39;elle désigne sont déjà rangées par Clients (1), par Bases (1) (motif sur l&#39;identifiant, le nom ou la machine)") {
		t.Errorf("saisie : %s", w.Body.String())
	}
	// Un choix à la main l'emporte sur toutes les règles.
	if err := st.SetPlacement(ctx, []string{"vps1/container:app123"}, "Main", ""); err != nil {
		t.Fatal(err)
	}
	w = post(t, h, "/parametres/liste/check", url.Values{"key": {"fleet.folders"}, "value": {"Tout=*"}}, true)
	if !strings.Contains(w.Body.String(), "les 2 qu&#39;elle désigne sont déjà rangées à la main dans Main (1), par Bases (1)") {
		t.Errorf("choix à la main : %s", w.Body.String())
	}
	// Un préfixe qui n'est pas un champ : le motif ne désigne rien, l'aperçu dit pourquoi.
	w = post(t, h, "/parametres/liste/check", url.Values{"key": {"fleet.folders"}, "value": {"X=projet:perso*"}}, true)
	if !strings.Contains(w.Body.String(), "« projet: » n&#39;est pas un champ") {
		t.Errorf("préfixe inconnu : %s", w.Body.String())
	}
}

// TestMissingFolder : un dossier sans cible (renommé, vieux lien, cookie resté) ne passe pas
// pour une base vide, et le cookie qui le désigne s'efface.
func TestMissingFolder(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	if err := st.SetFleetRules(ctx, "client-a=project:perso*", ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for _, path := range []string{"/", "/correctifs", "/failles", "/projets"} {
		code, body, hdr := get(t, h, "GET", path+"?dossier=Inconnu", nil)
		if code != 200 || !strings.Contains(body, "Aucune cible <span class=\"quiet\">dans le dossier Inconnu</span>") ||
			!strings.Contains(body, `<a href="`+path+`?dossier=&amp;etiquette=">Tout voir</a>`) || strings.Contains(body, "Rien d&#39;analysé") || strings.Contains(body, "rien d&#39;analysé") {
			t.Errorf("%s : dossier inconnu (%d)", path, code)
		}
		if !strings.Contains(hdr.Get("Set-Cookie"), "Max-Age=0") {
			t.Errorf("%s : un dossier inconnu ne doit pas être gardé : %q", path, hdr.Get("Set-Cookie"))
		}
	}
	// Un cookie resté sur un dossier disparu s'efface ; un dossier qui existe reste gardé.
	_, body, hdr := get(t, h, "GET", "/failles", map[string]string{"Cookie": cookieFolder + "=ancien"})
	if !strings.Contains(hdr.Get("Set-Cookie"), cookieFolder+"=; Path=/; Max-Age=0") || !strings.Contains(body, "dans le dossier ancien") {
		t.Errorf("cookie d'un dossier disparu : %q", hdr.Get("Set-Cookie"))
	}
	// Une étiquette sans cible, de même.
	_, body, hdr = get(t, h, "GET", "/failles?etiquette=nulle", nil)
	if !strings.Contains(body, "Aucune cible <span class=\"quiet\">avec l'étiquette nulle</span>") || !strings.Contains(hdr.Get("Set-Cookie"), cookieLabel+"=; Path=/; Max-Age=0") {
		t.Errorf("étiquette inconnue : %q", hdr.Get("Set-Cookie"))
	}
	_, body, hdr = get(t, h, "GET", "/failles", map[string]string{"Cookie": cookieFolder + "=client-a"})
	if hdr.Get("Set-Cookie") != "" || strings.Contains(body, "folder-missing") || !strings.Contains(body, "Dossier <b>client-a</b>") {
		t.Errorf("dossier existant : %q", hdr.Get("Set-Cookie"))
	}
}

// TestFolderCookieSecure : le cookie du dossier n'est Secure qu'en HTTPS (direct ou derrière un
// proxy qui le dit) : en HTTP simple par une adresse IP, le navigateur le refuserait.
func TestFolderCookieSecure(t *testing.T) {
	st := seed(t)
	if err := st.SetFleetRules(context.Background(), "client-a=project:perso*", ""); err != nil {
		t.Fatal(err)
	}
	// Avec un mot de passe : derrière un proxy, un dashboard sans connexion n'est plus ouvert.
	srv, err := New(st, "s3cret", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for _, c := range []struct {
		hdr    map[string]string
		secure bool
	}{
		{nil, false},
		{map[string]string{"X-Forwarded-Proto": "https"}, true},
		{map[string]string{"X-Forwarded-Proto": "http"}, false},
		{map[string]string{"Forwarded": `for=10.0.0.2;proto="https";host=argonis.exemple.org`}, true},
		{map[string]string{"Forwarded": "for=10.0.0.2;proto=http"}, false},
	} {
		send := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("argonis:s3cret"))}
		maps.Copy(send, c.hdr)
		_, _, hdr := get(t, h, "GET", "/failles?dossier=client-a", send)
		cookie := hdr.Get("Set-Cookie")
		if !strings.HasPrefix(cookie, cookieFolder+"=client-a") || strings.Contains(cookie, "; Secure") != c.secure {
			t.Errorf("%v : %q", c.hdr, cookie)
		}
	}
}

// TestFleetWidePages : Historique et Intrusions montrent toute la flotte et le disent quand un
// dossier ou une étiquette sont mémorisés ; sans eux, ou pour un dossier disparu, rien de plus.
func TestFleetWidePages(t *testing.T) {
	st := seed(t)
	if err := st.SetFleetRules(context.Background(), "client-a=project:perso*", "env:prod=node:vps1"); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for _, path := range []string{"/historique", "/intrusions"} {
		_, body, _ := get(t, h, "GET", path, map[string]string{"Cookie": cookieFolder + "=client-a"})
		if !strings.Contains(body, "Toute la flotte : le dossier client-a ne s&#39;applique pas ici") || strings.Contains(body, "Dossier <b>") {
			t.Errorf("%s : le dossier mémorisé doit être dit ignoré", path)
		}
		_, body, _ = get(t, h, "GET", path, map[string]string{"Cookie": cookieFolder + "=client-a; " + cookieLabel + "=env%3Aprod"})
		if !strings.Contains(body, "Toute la flotte : le dossier client-a et l&#39;étiquette env:prod ne s&#39;appliquent pas ici") {
			t.Errorf("%s : dossier et étiquette mémorisés", path)
		}
		for _, c := range []string{"", cookieFolder + "=ancien"} {
			if _, body, _ = get(t, h, "GET", path, map[string]string{"Cookie": c}); strings.Contains(body, "Toute la flotte") {
				t.Errorf("%s, cookie %q : pas de mention", path, c)
			}
		}
	}
}

// TestRuleDeadPatterns : un motif qui ne désigne rien est relevé avec le voisin probable, les
// cibles restées sans dossier sont listées sous les règles (plan du tour 7, correction 5).
func TestRuleDeadPatterns(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if err := st.SyncTargets(ctx, "vps2", []store.Target{{ID: "vps2/container:db", Kind: "container", Name: "db", Image: "postgres:16", Source: "image:db", State: "running"}}, ""); err != nil {
		t.Fatal(err)
	}
	// Sans règle ni dossier, rien n'est relevé : tout est sans dossier.
	if _, body, _ := get(t, h, "GET", "/parametres?tab=fleet", nil); strings.Contains(body, "sans dossier</b>") {
		t.Error("sans règle, la liste des cibles sans dossier n'a pas lieu d'être")
	}
	// « blog » seul ne désigne rien : c'est le nom de l'image.
	if _, err := settings.Save(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{"fleet.folders": "Perso=project:perso*,blog,nulle*"}}); err != nil {
		t.Fatal(err)
	}
	if err := srv.publishFleetRules(ctx, "fleet.folders"); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/parametres?tab=fleet", nil)
	for _, want := range []string{
		"range 1 cible : Mon &lt;blog&gt; (vps1)",
		"blog : ne désigne rien. Vouliez-vous image:blog (1 cible) ?",
		"nulle* : ne désigne rien.</span>", // aucun voisin ne désigne quoi que ce soit
		"<b>1 cible sans dossier</b> : db (vps2).",
		`href="/projets?dossier=-"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("onglet Dossiers : %q absent", want)
		}
	}
	if strings.Contains(body, "project:perso* : ne désigne rien") {
		t.Error("un motif qui désigne une cible n'est pas mort")
	}
	// La saisie le dit aussi, avant l'ajout.
	w := post(t, h, "/parametres/liste/check", url.Values{"key": {"fleet.folders"}, "value": {"Bases=postgres"}}, true)
	if !strings.Contains(w.Body.String(), "postgres : ne désigne rien. Vouliez-vous image:postgres (1 cible) ?") {
		t.Errorf("saisie : %s", w.Body.String())
	}
	w = post(t, h, "/parametres/liste/check", url.Values{"key": {"fleet.folders"}, "value": {"Bases=d"}}, true)
	if !strings.Contains(w.Body.String(), "d : ne désigne rien. Vouliez-vous d* (1 cible) ?") {
		t.Errorf("un préfixe sans étoile : %s", w.Body.String())
	}
	// Le compte des cibles sans dossier suit la liste enregistrée, comme les aperçus, avant
	// même que le collecteur ne publie les règles.
	if _, err := settings.Save(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{"fleet.folders": "Perso=project:perso*\nBases=image:postgres*"}}); err != nil {
		t.Fatal(err)
	}
	if _, body, _ := get(t, h, "GET", "/parametres?tab=fleet", nil); strings.Contains(body, "sans dossier</b>") || !strings.Contains(body, "range 1 cible : db (vps2)") {
		t.Errorf("règle enregistrée, pas encore publiée : db encore sans dossier : %s", body)
	}
}

// TestHookFolderMenu : la destination d'un dossier se choisit dans un menu « Pour », à côté de
// l'adresse (toujours masquée) ; « dossier=nom » tapé après l'adresse reste lu.
func TestHookFolderMenu(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if _, body, _ := get(t, h, "GET", "/parametres?tab=alerts", nil); strings.Contains(body, `name="folder"`) {
		t.Error("sans dossier, pas de menu « Pour »")
	}
	if _, err := settings.Save(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{"fleet.folders": "client-a=project:perso*\nclient b=image:postgres*"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncTargets(ctx, "vps2", []store.Target{{ID: "vps2/container:db", Kind: "container", Name: "db", Image: "postgres:16", Source: "image:db", State: "running"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := srv.publishFleetRules(ctx, "fleet.folders"); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/parametres?tab=alerts", nil)
	// Un dossier dont le nom ne s'écrit pas après une adresse est grisé, et dit pourquoi.
	if !strings.Contains(body, `disabled>dossier client b (1 cible) : nom avec espace, virgule ou =, à renommer dans les règles</option>`) {
		t.Errorf("dossier grisé sans raison : %s", body)
	}
	for _, want := range []string{`type="password" name="url"`, `<select name="folder">`, `<option value="">tout le parc</option>`, `<option value="client-a">dossier client-a (1 cible)</option>`, `<option value="-">les cibles sans dossier</option>`} {
		if !strings.Contains(body, want) {
			t.Errorf("menu « Pour » : %q absent", want)
		}
	}
	w := post(t, h, "/parametres/destinations/add", url.Values{"url": {"https://ntfy.sh/argonis-dossier"}, "folder": {"client-a"}}, true)
	if !strings.Contains(w.Body.String(), "dossier client-a") {
		t.Errorf("destination du dossier : %s", w.Body.String())
	}
	post(t, h, "/parametres/destinations/add", url.Values{"url": {"https://ntfy.sh/argonis-ancien dossier=-"}}, true)
	post(t, h, "/parametres/destinations/add", url.Values{"url": {"https://ntfy.sh/argonis-tout"}, "folder": {""}}, true)
	v, err := settings.Load(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	want := "ntfy:https://ntfy.sh/argonis-dossier dossier=client-a\nntfy:https://ntfy.sh/argonis-ancien dossier=-\nntfy:https://ntfy.sh/argonis-tout"
	if v["alerts.webhooks"] != want {
		t.Errorf("destinations enregistrées :\n%s\nattendu :\n%s", v["alerts.webhooks"], want)
	}
	if w := post(t, h, "/parametres/destinations/add", url.Values{"url": {"https://ntfy.sh/x"}, "folder": {"mon dossier"}}, true); !strings.Contains(w.Body.String(), "Renommez-le") {
		t.Errorf("un nom de dossier avec une espace : %s", w.Body.String())
	}
}
