package web

import (
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// Les gestes de même titre dans plusieurs projets font une ligne ; les « Réduire l'exposition »
// aussi, quel que soit leur titre ; les étapes identiques ne sont dites qu'une fois.
func TestActionRows(t *testing.T) {
	npm := func(project string, fixes int, steps ...string) store.Action {
		return store.Action{
			ID: "npm-" + project, Kind: "direct", Title: "Mettre à jour les dépendances npm de app", Project: project,
			Targets: []store.ActionTarget{{Name: project + "-web"}}, Fixes: fixes, Steps: steps,
		}
	}
	mitigate := func(name string, exploited int) store.Action {
		return store.Action{
			ID: "mit-" + name, Kind: store.ActMitigate, Title: "Réduire l'exposition de " + name + " en attendant un correctif",
			Project: name, Targets: []store.ActionTarget{{Name: name}}, Fixes: 1, Exploited: exploited, Urgent: true,
		}
	}
	rows := actionRows([]store.Action{
		npm("alpha", 6, "npm update"),
		mitigate("web-1", 2),
		npm("beta", 16, "npm update"),
		mitigate("web-2", 1),
		{ID: "host", Kind: "host", Title: "Mettre à jour les paquets de node1", Project: "node1", Targets: []store.ActionTarget{{Name: "node1"}}, Fixes: 3},
	})
	if len(rows) != 3 {
		t.Fatalf("%d lignes, attendu 3", len(rows))
	}
	n := rows[0]
	if !n.Many() || len(n.Projects) != 2 || n.MinFix != 6 || n.MaxFix != 16 || !n.SameSteps {
		t.Errorf("npm : %+v", n)
	}
	m := rows[1]
	if len(m.Same) != 2 || !m.Urgent || m.Exploited != 2 || m.Title != "Réduire l'exposition de 2 cibles en attendant un correctif" {
		t.Errorf("exposition : titre %q, %d gestes, %d exploitées", m.Title, len(m.Same), m.Exploited)
	}
	if h := rows[2]; h.Many() || h.ShowProject() {
		t.Errorf("hôte : une ligne seule, sans répéter « node1 » : %+v", h)
	}

	split := actionRows([]store.Action{npm("alpha", 6, "npm update"), npm("beta", 16, "pnpm update")})
	if split[0].SameSteps {
		t.Error("étapes différentes : chaque projet garde les siennes")
	}
	a, b := npm("alpha", 6, "npm update"), npm("beta", 16, "npm update")
	a.Verify, b.Verify = "npm ls --all", "pnpm ls"
	if actionRows([]store.Action{a, b})[0].SameSteps {
		t.Error("vérifications différentes : chaque projet garde la sienne")
	}
}
