package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// La fiche d'une cible dont l'image est construite sur la machine dit pourquoi elle est à vous,
// et comment la corriger pour une image d'éditeur chargée ou figée.
func TestTargetSaysImageBuiltHere(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	if err := st.SyncTargets(ctx, "vps2", []store.Target{{ID: "vps2/container:app-web-1", Kind: "container", Name: "app-web-1", Image: "app-web", Source: "image:app", Own: true, Built: true}}, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, srv.Handler(), "GET", "/targets/"+url.PathEscape("vps2/container:app-web-1"), nil)
	for _, want := range []string{
		"développé par vous : image construite sur cette machine",
		"automatique (développé par vous : image construite sur cette machine)",
		"docker load",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("fiche : %q manque", want)
		}
	}
}
