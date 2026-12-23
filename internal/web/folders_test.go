package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

func TestFolders(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	if err := st.SyncTargets(ctx, "vps2", []store.Target{{ID: "vps2/container:db", Kind: "container", Name: "db", Image: "postgres:16", Source: "image:db", State: "running"}}, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Sans règle : la page Projets reste celle d'avant, avec une seule entrée pour ranger.
	_, body, _ := get(t, h, "GET", "/projets?vue=groupes", nil)
	if strings.Contains(body, `class="pfolder`) || strings.Contains(body, "folder-scope") || strings.Contains(body, "dossiers,") ||
		strings.Count(body, "Ranger dans un dossier") != 1 || !strings.Contains(body, `<option>Perso / production</option>`) {
		t.Fatal("sans dossier, rien ne doit changer à l'écran, sauf une entrée pour ranger")
	}
	// Deux machines : la vue de flotte, une ligne par machine, la plus pressante d'abord.
	if strings.Count(body, `<li class="fleet-row`) != 2 || !strings.Contains(body, `<span class="fr-name">vps2`) {
		t.Error("vue de flotte absente")
	}
	// vps2 n'est vue que par un conteneur : pas de lien vers une cible hôte qui n'existe pas.
	if strings.Contains(body, `href="/targets/vps2%2Fhost"`) {
		t.Error("lien vers une cible hôte absente")
	}
	// Cette entrée range un groupe entier par son nom.
	if code := postForm(t, h, "/projets/ranger", url.Values{"group": {"Perso / production"}, "folder": {"blog"}}, true); code != http.StatusNoContent {
		t.Fatalf("ranger un groupe : %d", code)
	}
	if f, _, _ := st.Placement(ctx, "vps1/container:app123"); f != "blog" {
		t.Fatalf("groupe non rangé : %q", f)
	}
	if err := st.SetPlacement(ctx, []string{"vps1/container:app123"}, "", ""); err != nil {
		t.Fatal(err)
	}

	if err := st.SetFleetRules(ctx, "client-a=project:perso*", "env:prod=node:vps1"); err != nil {
		t.Fatal(err)
	}
	_, body, _ = get(t, h, "GET", "/projets?vue=groupes", nil)
	for _, want := range []string{`class="pfolder`, ">client-a<", ">Sans dossier<", `href="?dossier=client-a"`, `<a class="tag" href="?etiquette=env%3Aprod"`, "2 dossiers, "} {
		if !strings.Contains(body, want) {
			t.Errorf("Projets par dossier : %q absent", want)
		}
	}

	// ?dossier= choisit le dossier et le garde : Aperçu, À faire et Failles le suivent.
	code, body, hdr := get(t, h, "GET", "/failles?dossier=client-a", nil)
	cookie := hdr.Get("Set-Cookie")
	if code != 200 || !strings.Contains(cookie, cookieFolder+"=client-a") || !strings.Contains(body, "folder-scope") || !strings.Contains(body, "CVE-2026-1111") {
		t.Fatalf("filtre : %d %q", code, cookie)
	}
	jar := map[string]string{"Cookie": strings.Split(cookie, ";")[0]}
	for _, path := range []string{"/", "/correctifs", "/failles", "/projets"} {
		if _, body, _ = get(t, h, "GET", path, jar); !strings.Contains(body, "Dossier <b>client-a</b>") {
			t.Errorf("%s : le dossier ne suit pas la navigation", path)
		}
	}
	// Le cache des pages distingue les dossiers.
	_, body, _ = get(t, h, "GET", "/failles", map[string]string{"Cookie": cookieFolder + "=-"})
	if strings.Contains(body, "CVE-2026-1111") || !strings.Contains(body, "Dossier <b>sans dossier</b>") {
		t.Error("sans dossier : la faille du blog ne doit pas paraître")
	}
	if _, body, _ = get(t, h, "GET", "/failles/export?format=json", map[string]string{"Cookie": cookieFolder + "=-"}); strings.TrimSpace(body) != "[]" {
		t.Errorf("l'export suit le dossier : %s", body)
	}
	// Le « × » de la puce oublie le dossier et garde les autres filtres.
	if _, body, _ = get(t, h, "GET", "/failles?q=lodash&kev=1", jar); !strings.Contains(body, `href="/failles?dossier=&amp;f=exploitee%3Aest%3Aoui&amp;q=lodash"`) {
		t.Error("le × de la puce doit garder les filtres de la page")
	}
	// ?dossier= vide l'oublie.
	if _, _, hdr = get(t, h, "GET", "/?dossier=", jar); !strings.Contains(hdr.Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("cookie non effacé : %q", hdr.Get("Set-Cookie"))
	}

	// Ranger à la main depuis la page Projets.
	form := url.Values{"id": {"vps2/container:db", "inconnue"}, "folder": {"perso"}, "labels": {"client:x"}}
	if code := postForm(t, h, "/projets/ranger", form, false); code != http.StatusForbidden {
		t.Fatalf("sans HX-Request : %d", code)
	}
	if code := postForm(t, h, "/projets/ranger", form, true); code != http.StatusNoContent {
		t.Fatalf("ranger : %d", code)
	}
	if f, l, _ := st.Placement(ctx, "vps2/container:db"); f != "perso" || l != "client:x" {
		t.Fatalf("%q %q", f, l)
	}
	if f, _, _ := st.Placement(ctx, "inconnue"); f != "" {
		t.Fatal("une cible inconnue ne doit rien recevoir")
	}
	// Une étiquette mal écrite d'une famille connue est refusée, à côté du bouton, avec la
	// valeur sans doute voulue ; rien n'est rangé.
	bad := url.Values{"id": {"vps2/container:db"}, "folder": {"autre"}, "labels": {"exposition:privé"}}
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/projets/ranger", strings.NewReader(bad.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "Étiquette « exposition:privé » inconnue, vouliez-vous « exposition:interne »") || rec.Header().Get("HX-Refresh") != "" {
		t.Fatalf("étiquette mal écrite : %d %q", rec.Code, rec.Body.String())
	}
	if f, _, _ := st.Placement(ctx, "vps2/container:db"); f != "perso" {
		t.Fatalf("rien ne doit changer : %q", f)
	}
	_, body, _ = get(t, h, "GET", "/projets?vue=groupes&dossier=", nil)
	if !strings.Contains(body, ">perso<") || strings.Contains(body, ">Sans dossier<") || !strings.Contains(body, `value="perso"`) {
		t.Error("le dossier choisi à la main doit l'emporter")
	}

	// Le filtre par étiquette, comme celui par dossier : une puce, un cookie, combinable.
	_, body, hdr = get(t, h, "GET", "/failles?etiquette=client:x&kev=1", nil)
	if !strings.Contains(body, "Étiquette <b>client:x</b>") || !strings.Contains(body, `href="/failles?etiquette=&amp;f=exploitee%3Aest%3Aoui"`) || !strings.Contains(hdr.Get("Set-Cookie"), "argonis_etiquette=client%3Ax") {
		t.Error("puce d'étiquette absente ou cookie non posé")
	}
	_, body, _ = get(t, h, "GET", "/projets?dossier=&etiquette=client:x", nil)
	if !strings.Contains(body, "1 cible sur 1 machine") {
		t.Error("Projets restreint à l'étiquette")
	}

	// L'état en Markdown, restreint comme la page (ici à l'étiquette, gardée par le cookie).
	_, body, hdr = get(t, h, "GET", "/projets/etat.md?dossier=&etiquette=client:x", nil)
	if !strings.HasPrefix(body, "# État de la flotte · étiquette client:x\n") || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") || !strings.Contains(body, "| vps2 |") || strings.Contains(body, "| vps1 |") {
		t.Errorf("état en Markdown :\n%s", body)
	}
}

func postForm(t *testing.T, h http.Handler, path string, form url.Values, htmx bool) int {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if htmx {
		req.Header.Set("HX-Request", "true")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestAdoptSuggestion(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	if err := st.SyncTargets(ctx, "vps2", []store.Target{{ID: "vps2/container:db", Kind: "container", Name: "db", Image: "postgres:16", Source: "image:db", State: "running"}}, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", "/projets?vue=groupes", nil)
	if !strings.Contains(body, "Rangements proposés") || !strings.Contains(body, "Un dossier par machine") || !strings.Contains(body, `<details class="pg-suggest" open>`) {
		t.Fatal("sans dossier, les rangements proposés sont ouverts sur Projets")
	}
	if code := postForm(t, h, "/projets/regles", url.Values{"key": {store.SuggestNode}}, false); code != http.StatusForbidden {
		t.Fatalf("sans HX-Request : %d", code)
	}
	if code := postForm(t, h, "/projets/regles", url.Values{"key": {"inconnue"}}, true); code != http.StatusConflict {
		t.Fatalf("clé inconnue : %d", code)
	}
	if code := postForm(t, h, "/projets/regles", url.Values{"key": {store.SuggestNode}}, true); code != http.StatusNoContent {
		t.Fatalf("accepter : %d", code)
	}
	folders, _, _ := st.FleetRules(ctx)
	if folders != "vps1=node:vps1\nvps2=node:vps2" {
		t.Fatalf("règles appliquées tout de suite : %q", folders)
	}
	if v, _ := settings.Load(ctx, st); v[settings.KeyFolders] != folders {
		t.Fatalf("règles enregistrées comme réglage : %q", v[settings.KeyFolders])
	}
	_, body, _ = get(t, h, "GET", "/projets?vue=groupes", nil)
	if !strings.Contains(body, `class="pfolder`) || strings.Contains(body, "Un dossier par machine") {
		t.Error("après l'accord : la page se range, la proposition disparaît")
	}
}
