package store

import (
	"context"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

const opFile = "flux/tooling/apps/infisical/helmrelease.yaml"

func opPR(n int, mod func(*RepoPR)) RepoPR {
	p := RepoPR{
		Scope: "infra", Number: n, Title: "update infisical", URL: "https://github.com/o/infra/pull/" + string(rune('0'+n%10)), Branch: "renovate/infisical",
		CI: "success", UpdatedAt: time.Now(), Changes: []PRChange{{File: opFile, Old: "v0.167.23", New: "v0.167.28", Context: "repository: infisical/infisical\n tag: v0.167.23"}},
	}
	if mod != nil {
		mod(&p)
	}
	return p
}

// opPlan : l'image Infisical tourne en v0.167.23 (HelmRelease Flux), la v0.167.28 est connue.
func opPlan(t *testing.T, st *Store, prs []RepoPR) ActionPlan {
	t.Helper()
	ctx := context.Background()
	must(t, st.ReplacePackages(ctx, "image:inf", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	flux := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "infisical", Workload: "Deployment/infisical", Container: "infisical", Release: "infisical", Chart: "infisical-standalone"}
	must(t, st.SyncTargets(ctx, "infra.m1", []Target{{ID: "n/container:infisical/infisical", Kind: "container", Name: "infisical/infisical", Image: "infisical/infisical:v0.167.23", Source: "image:inf", Project: "infisical", Deploy: flux}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.ReplaceBumps(ctx, "infra", []Bump{{
		ID: "i1", Scope: "infra", Repo: "infra", File: opFile, Line: 20, Kind: "image", Name: "infisical/infisical",
		Current: "v0.167.23", Latest: "v0.167.28", Owner: "infisical", Namespace: "infisical",
	}}))
	must(t, st.SetMeta(ctx, MetaRepoCount, "1"))
	if len(prs) > 0 {
		must(t, st.ReplaceRepoPRs(ctx, "infra", prs))
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) == 0 {
		t.Fatal("aucune action")
	}
	return plan
}

func opAction(t *testing.T, prs []RepoPR) Action {
	t.Helper()
	return opPlan(t, openTest(t), prs).Actions[0]
}

func TestCanOpenPR(t *testing.T) {
	a := opAction(t, nil)
	if !a.CanOpenPR() || !a.Declared[0].CanOpenPR() {
		t.Fatalf("une déclaration sans PR se prête à l'ouverture : %+v", a.Declared)
	}
	a = opAction(t, []RepoPR{opPR(457, nil)})
	if a.CanOpenPR() {
		t.Error("une PR de Renovate est déjà ouverte")
	}
	// Une PR fusionnée bloque aussi : la ligne a déjà bougé dans le dépôt, le bouton échouerait.
	a = opAction(t, []RepoPR{opPR(457, func(p *RepoPR) { p.Merged = true })})
	if a.CanOpenPR() || (len(a.Declared) > 0 && a.Declared[0].CanOpenPR()) {
		t.Error("une PR fusionnée ne doit pas laisser proposer l'ouverture")
	}
}

func TestRequestOpenPR(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	// Même fixture que infisicalPlanAt, sur la base `st`.
	plan := opPlan(t, st, nil)
	a := plan.Actions[0]
	req, err := st.RequestOpenPR(ctx, a.ID, "infra", opFile)
	if err != nil {
		t.Fatal(err)
	}
	if req.Latest != "v0.167.28" || req.Current != "v0.167.23" || req.Line != 20 || len(req.Vulns) == 0 || req.Priority == 0 || req.ActionTitle == "" {
		t.Errorf("demande : %+v", req)
	}
	if r, ok := st.OpenPRResultFor(ctx, "infra", opFile, "infisical/infisical"); !ok || r.State != "pending" {
		t.Errorf("résultat initial : %+v %v", r, ok)
	}
	// Une seule demande à la fois.
	if _, err := st.RequestOpenPR(ctx, a.ID, "infra", opFile); err == nil {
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
	if _, err := st.RequestOpenPR(ctx, "nope", "infra", opFile); err == nil {
		t.Error("action inconnue acceptée")
	}
	if _, err := st.RequestOpenPR(ctx, a.ID, "infra", "autre.yaml"); err == nil {
		t.Error("ligne inconnue acceptée")
	}
}

func TestRequestOpenPRRefusedWhenPRExists(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	plan := opPlan(t, st, []RepoPR{opPR(457, nil)})
	if _, err := st.RequestOpenPR(ctx, plan.Actions[0].ID, "infra", opFile); err == nil {
		t.Fatal("une PR existe déjà : pas de demande")
	}
	if raw, _ := st.Meta(ctx, MetaOpenPRRequest); raw != "" {
		t.Errorf("aucune demande ne doit être déposée : %s", raw)
	}
}

func TestReadyFirst(t *testing.T) {
	mk := func(id string, prio int, st, ci string) Action {
		a := Action{ID: id, Priority: prio, Relevant: 1}
		if st != "" {
			a.Declared = []ActionDecl{{PR: &ActionPR{State: st, CI: ci}}}
		}
		return a
	}
	acts := []Action{
		mk("hot", 99, "", ""), mk("red", 90, "open", "failure"), mk("ready-low", 40, "open", "success"),
		mk("ready-high", 80, "open", "success"), mk("conflict", 70, "conflict", "success"), mk("draft", 60, "draft", "success"),
	}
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
