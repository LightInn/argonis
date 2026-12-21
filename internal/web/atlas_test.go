package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/settings"
)

func TestAtlasRoutes(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	code, body, _ := get(t, h, "GET", "/scene", nil)
	var sc map[string]any
	if code != 200 || json.Unmarshal([]byte(body), &sc) != nil {
		t.Fatalf("scène %d : %s", code, body)
	}
	for _, k := range []string{"critical", "urgent", "running", "fog", "alerts"} {
		if _, ok := sc[k]; !ok {
			t.Errorf("scène sans %q : %s", k, body)
		}
	}
	if code, body, _ := get(t, h, "GET", "/palette", nil); code != 200 || !strings.Contains(body, `"targets"`) {
		t.Errorf("palette %d : %s", code, body)
	}
	if code, _, _ := get(t, h, "GET", "/alertes", nil); code != 200 {
		t.Errorf("alertes %d", code)
	}
	if code, body, _ := get(t, h, "GET", "/correctifs", nil); code != 200 || !strings.Contains(body, `aria-current="page"`) {
		t.Errorf("correctifs %d", code)
	}
	if code, body, _ := get(t, h, "GET", "/pre", nil); code != 200 || !strings.Contains(body, "pre-page") {
		t.Errorf("pré %d", code)
	}
}

// Le mode sobre enregistré s'impose à toutes les pages, sans attendre le collecteur.
func TestSoberSetting(t *testing.T) {
	st := seed(t)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	if _, body, _ := get(t, h, "GET", "/", nil); strings.Contains(body, "data-sober") {
		t.Fatal("mode sobre actif sans réglage")
	}
	if _, err := settings.Apply(context.Background(), st, settings.BaseFromView(nil), settings.Change{Set: map[string]string{"display.sober": "true"}}); err != nil {
		t.Fatal(err)
	}
	srv.forgetSober()
	for _, u := range []string{"/", "/failles", "/parametres?tab=display"} {
		if _, body, _ := get(t, h, "GET", u, nil); !strings.Contains(body, `data-sober="1" data-sober-forced="1"`) {
			t.Errorf("%s : mode sobre non appliqué", u)
		}
	}
	if _, body, _ := get(t, h, "GET", "/parametres?tab=display", nil); !strings.Contains(body, "Mode sobre") || !strings.Contains(body, "data-sober-toggle") {
		t.Error("onglet Interface incomplet")
	}
}

// À faire : sans dépôt connecté, la page le dit une fois, en tête, avec le lien vers les réglages ;
// les remarques générales répétées par plusieurs gestes ne sont dites qu'une fois.
func TestCorrectifsSaysOnceWhatEveryActionShares(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, srv.Handler(), "GET", "/correctifs", nil)
	if n := strings.Count(body, "Sans dépôt d'infrastructure connecté"); n != 1 || !strings.Contains(body, `href="/parametres?tab=connectors#conn-depots"`) {
		t.Errorf("« aucun dépôt » dit %d fois", n)
	}
	if n := strings.Count(body, "Le nombre de failles corrigées dépend"); n > 1 {
		t.Errorf("remarque répétée %d fois", n)
	}
	st, _ := infisicalStore(t, nil)
	srv2, _ := New(st, "", "test")
	if _, body, _ := get(t, srv2.Handler(), "GET", "/correctifs", nil); strings.Contains(body, "Sans dépôt d'infrastructure") {
		t.Error("un dépôt est connecté : rien à dire")
	}
}
