package store

import (
	"context"
	"testing"
)

func TestCanOpenPR(t *testing.T) {
	a := infisicalAction(t, nil, "1", "v0.167.28")
	if !a.CanOpenPR() || !a.Declared[0].CanOpenPR() {
		t.Fatalf("une déclaration sans PR se prête à l'ouverture : %+v", a.Declared)
	}
	a = infisicalAction(t, []RepoPR{infPR(457, "v0.167.28", nil)}, "1", "v0.167.28")
	if a.CanOpenPR() {
		t.Error("une PR de Renovate est déjà ouverte")
	}
	a = infisicalAction(t, []RepoPR{infPR(457, "v0.167.28", func(p *RepoPR) { p.Merged = true })}, "1", "v0.167.28")
	if !a.CanOpenPR() {
		t.Error("une PR fusionnée ne bloque pas (la ligne n'a pas bougé)")
	}
}

func TestRequestOpenPR(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	// Même fixture que infisicalPlanAt, sur la base `st`.
	plan := infisicalPlanOn(t, st, nil)
	a := plan.Actions[0]
	req, err := st.RequestOpenPR(ctx, a.ID, "infra", infFile)
	if err != nil {
		t.Fatal(err)
	}
	if req.Latest != "v0.167.28" || req.Current != "v0.167.23" || req.Line != 20 || len(req.Vulns) == 0 || req.Priority == 0 || req.ActionTitle == "" {
		t.Errorf("demande : %+v", req)
	}
	if r, ok := st.OpenPRResultFor(ctx, "infra", infFile, "infisical/infisical"); !ok || r.State != "pending" {
		t.Errorf("résultat initial : %+v %v", r, ok)
	}
	// Une seule demande à la fois.
	if _, err := st.RequestOpenPR(ctx, a.ID, "infra", infFile); err == nil {
		t.Error("deuxième demande acceptée alors que la première attend")
	}
	got, ok, err := st.TakeOpenPRRequest(ctx)
	if err != nil || !ok || got.Name != "infisical/infisical" {
		t.Fatalf("prise : %+v %v %v", got, ok, err)
	}
	if _, ok, _ := st.TakeOpenPRRequest(ctx); ok {
		t.Error("la demande doit être consommée")
	}
	// Action ou ligne inconnue.
	if _, err := st.RequestOpenPR(ctx, "nope", "infra", infFile); err == nil {
		t.Error("action inconnue acceptée")
	}
	if _, err := st.RequestOpenPR(ctx, a.ID, "infra", "autre.yaml"); err == nil {
		t.Error("ligne inconnue acceptée")
	}
}

func TestRequestOpenPRRefusedWhenPRExists(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	plan := infisicalPlanOn(t, st, []RepoPR{infPR(457, "v0.167.28", nil)})
	if _, err := st.RequestOpenPR(ctx, plan.Actions[0].ID, "infra", infFile); err == nil {
		t.Fatal("une PR existe déjà : pas de demande")
	}
	if raw, _ := st.Meta(ctx, MetaOpenPRRequest); raw != "" {
		t.Errorf("aucune demande ne doit être déposée : %s", raw)
	}
}

func TestReadyFirst(t *testing.T) {
	mk := func(id string, prio int, st, ci string) Action {
		a := Action{ID: id, Priority: prio}
		if st != "" {
			a.Declared = []ActionDecl{{PR: &ActionPR{State: st, CI: ci}}}
		}
		return a
	}
	acts := []Action{mk("hot", 99, "", ""), mk("red", 90, "open", "failure"), mk("ready-low", 40, "open", "success"),
		mk("ready-high", 80, "open", "success"), mk("conflict", 70, "conflict", "success"), mk("draft", 60, "draft", "success")}
	// Entrée déjà triée par priorité décroissante, comme le plan.
	ReadyFirst([]Action{}) // pas de panique sur vide
	sortByPrio(acts)
	ReadyFirst(acts)
	var ids []string
	for _, a := range acts {
		ids = append(ids, a.ID)
	}
	want := []string{"ready-high", "ready-low", "hot", "red", "conflict", "draft"}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("ordre %v, attendu %v", ids, want)
		}
	}
	if ReadyCount(acts) != 2 {
		t.Errorf("prêtes : %d", ReadyCount(acts))
	}
}

func sortByPrio(a []Action) {
	for i := range a {
		for j := i + 1; j < len(a); j++ {
			if a[j].Priority > a[i].Priority {
				a[i], a[j] = a[j], a[i]
			}
		}
	}
}
