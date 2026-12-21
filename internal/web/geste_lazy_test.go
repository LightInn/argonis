package web

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var lazyGeste = regexp.MustCompile(`hx-get="(` + regexp.QuoteMeta(pathGeste) + `\?[^"]+)"`)

// withGestes : la page suivie du détail de chacun de ses gestes, chargé comme au dépliage, ceux
// des plis par genre compris.
func withGestes(t *testing.T, fetch func(path string) string, body string) string {
	t.Helper()
	for _, m := range lazyKind.FindAllStringSubmatch(body, -1) {
		body += fetch(html.UnescapeString(m[1]))
	}
	var b strings.Builder
	b.WriteString(body)
	for _, m := range lazyGeste.FindAllStringSubmatch(body, -1) {
		b.WriteString(fetch(html.UnescapeString(m[1])))
	}
	return b.String()
}

// getGestes : GET d'une page, détails des gestes compris.
func getGestes(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	_, body, _ := get(t, h, "GET", path, nil)
	return withGestes(t, func(p string) string {
		code, b, _ := get(t, h, "GET", p, nil)
		if code != http.StatusOK {
			t.Fatalf("%s : %d", p, code)
		}
		return b
	}, body)
}

// La page ne porte que les lignes ; le détail d'un geste (commande, revérifier, décider) vient
// à son dépliage, de la même ligne sur À faire comme sur l'aperçu, et une session de lecture
// peut le charger.
func TestGesteDetailLoadsOnOpen(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for _, page := range []string{"/", "/correctifs"} {
		_, body, _ := get(t, h, "GET", page, nil)
		urls := lazyGeste.FindAllStringSubmatch(body, -1)
		if len(urls) == 0 {
			t.Fatalf("%s : aucun geste chargé au dépliage", page)
		}
		if strings.Contains(body, `hx-post="/actions/recheck"`) || strings.Contains(body, `class="act-decide"`) {
			t.Errorf("%s : le détail replié des gestes est rendu d'avance", page)
		}
		for _, m := range urls {
			code, frag, _ := get(t, h, "GET", html.UnescapeString(m[1]), nil)
			if code != http.StatusOK || !strings.Contains(frag, `hx-post="/actions/recheck"`) || !strings.Contains(frag, "Décider de ce geste") {
				t.Fatalf("%s : détail %s : %d\n%s", page, m[1], code, frag)
			}
			if strings.Contains(frag, "<html") || strings.Contains(frag, "a changé depuis") {
				t.Errorf("%s : détail %s : pas le fragment de la ligne", page, m[1])
			}
		}
	}
	if _, frag, _ := get(t, h, "GET", pathGeste+"?id=inconnu", nil); !strings.Contains(frag, "a changé depuis") {
		t.Error("geste disparu : pas d'avis")
	}
	if !readerRoutes["GET "+pathGeste] {
		t.Error("le détail d'un geste est fermé aux sessions de lecture")
	}
}

// Le détail d'un geste nomme toujours ses cibles en liens, même quand le résumé de la ligne (qui
// n'est pas un lien) les donne déjà : on passe d'un geste à la page de sa cible en un clic.
func TestGesteDetailLinksItsTargets(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	plan, err := st.Actions(t.Context(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	page := getGestes(t, h, "/correctifs")
	var few int
	for _, a := range plan.Actions {
		if len(a.Targets) > 3 {
			continue
		}
		few++
		for _, tg := range a.Targets {
			if !strings.Contains(page, `<a href="/targets/`+url.PathEscape(tg.ID)+`">`+html.EscapeString(tg.Name)+`</a>`) {
				t.Errorf("%s : la cible %s n'est pas un lien dans le détail", a.Title, tg.Name)
			}
		}
	}
	if few == 0 {
		t.Fatal("aucun geste à 3 cibles ou moins dans le jeu de test")
	}
}
