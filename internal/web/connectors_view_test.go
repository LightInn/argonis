package web

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/settings"
)

// Réglages › Connecteurs : une section repliée par connecteur, son état sur la ligne ; une seule
// ouverte à la fois (même name) ; les suivis Debian et Ubuntu y ont leur interrupteur.
func TestConnectorsFolded(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	section := func(body, id string) string {
		t.Helper()
		i := strings.Index(body, `id="`+id+`"`)
		if i < 0 {
			t.Fatalf("section %s absente", id)
		}
		j := strings.Index(body[i:], "</summary>")
		return body[i : i+j]
	}

	_, body, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	if n := strings.Count(body, `<details class="fold" name="connecteurs"`); n != 4 {
		t.Errorf("%d sections repliées, 4 attendues", n)
	}
	if strings.Contains(body, `name="connecteurs" id="conn-depots" open`) {
		t.Error("rien n'est ouvert d'office")
	}
	for id, want := range map[string]string{
		"conn-depots":  "non configuré",
		"conn-coolify": "non configuré",
		"conn-veille":  "aucun flux",
	} {
		if s := section(body, id); !strings.Contains(s, want) || strings.Contains(s, "conn-state on") {
			t.Errorf("%s : %q attendu, éteint :\n%s", id, want, s)
		}
	}
	if s := section(body, "conn-sources"); !strings.Contains(s, "6 sur 6 actives") || !strings.Contains(s, "conn-state on") {
		t.Errorf("sources actives par défaut :\n%s", s)
	}
	for _, k := range []string{"connectors.debian", "connectors.ubuntu"} {
		if !strings.Contains(body, `id="f-`+k+`"`) {
			t.Errorf("interrupteur %s absent", k)
		}
	}

	if _, err := settings.Save(t.Context(), st, srv.Fallback, settings.Change{Set: map[string]string{
		"connectors.github_token":  "ghp_essai",
		"connectors.repos":         "o/infra\no/prod",
		"connectors.coolify_url":   "https://coolify.exemple.fr/",
		"connectors.coolify_token": "jeton-essai",
		"connectors.nvd":           "false",
		"watch.feeds":              "https://exemple.fr/flux.xml",
	}}); err != nil {
		t.Fatal(err)
	}
	_, body, _ = get(t, h, "GET", "/parametres?tab=connectors", nil)
	for id, want := range map[string]string{
		"conn-depots":  "2 dépôts",
		"conn-sources": "5 sur 6 actives",
		"conn-coolify": "coolify.exemple.fr",
		"conn-veille":  "1 flux",
	} {
		if s := section(body, id); !strings.Contains(s, want) || !strings.Contains(s, "conn-state on") {
			t.Errorf("%s : %q attendu, allumé :\n%s", id, want, s)
		}
	}
	if strings.Contains(body, "ghp_essai") {
		t.Error("le jeton ne sort jamais")
	}
}

// L'état en Markdown se déplie dans Projets avec « Copier » : le fichier brut, servi en texte,
// s'afficherait à 980 px de large sur un téléphone.
func TestFleetMarkdownView(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, page, _ := get(t, h, "GET", "/projets", nil)
	if !strings.Contains(page, `hx-get="/projets/etat"`) {
		t.Error("Projets doit charger l'état en Markdown dans son repli")
	}
	code, body, hdr := get(t, h, "GET", "/projets/etat", nil)
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("fragment : %d %s", code, hdr.Get("Content-Type"))
	}
	_, raw, _ := get(t, h, "GET", "/projets/etat.md", nil)
	if !strings.Contains(body, `<pre class="cmd brk" id="fleet-md">`) || !strings.Contains(body, `data-copy="#fleet-md"`) || !strings.Contains(body, `href="/projets/etat.md" download`) {
		t.Errorf("fragment :\n%s", body)
	}
	if first, _, _ := strings.Cut(raw, "\n"); !strings.Contains(body, first) {
		t.Errorf("le fragment doit montrer le même Markdown (%q)", first)
	}
}
