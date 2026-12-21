package web

import (
	"regexp"
	"strings"
	"testing"
)

// La page d'une cible montre ses gestes d'abord ; la liste de ses failles se déplie à la
// demande, comme le registre de Failles. Sans geste, ou dans la vue du bruit, elle reste dépliée.
func TestTargetFindingsFolded(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, projets, _ := get(t, h, "GET", "/projets", nil)
	folded := 0
	for _, m := range regexp.MustCompile(`href="(/targets/[^"#]+)"`).FindAllStringSubmatch(projets, -1) {
		_, body, _ := get(t, h, "GET", m[1], nil)
		withActions := strings.Contains(body, `<section id="actions">`)
		isFolded := strings.Contains(body, `<details class="fold registry" id="findings" data-registry>`)
		if isFolded && !withActions {
			t.Errorf("%s : liste repliée sans geste à montrer d'abord", m[1])
		}
		if isFolded {
			folded++
			if _, noise, _ := get(t, h, "GET", m[1]+"?relevance=noise", nil); strings.Contains(noise, `class="fold registry"`) {
				t.Errorf("%s : la vue du bruit doit montrer sa liste", m[1])
			}
		}
	}
	if folded == 0 {
		t.Error("aucune cible avec des gestes n'a replié sa liste")
	}
}
