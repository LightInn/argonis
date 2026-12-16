package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

const infFile = "flux/tooling/apps/infisical/helmrelease.yaml"

func infPR(n int, to string, mod func(*RepoPR)) RepoPR {
	p := RepoPR{Scope: "infra", Number: n, Title: "update infisical/infisical docker tag to " + to, URL: "https://github.com/rhyzom-io/infra/pull/" + itoa(n),
		Branch: "renovate/infisical-infisical-0.x", CI: "success", UpdatedAt: time.Now().Add(-time.Hour),
		Changes: []PRChange{{File: infFile, Old: "v0.167.23", New: to, Context: "repository: infisical/infisical\n tag: v0.167.23"}}}
	if mod != nil {
		mod(&p)
	}
	return p
}

func itoa(n int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + fmtInt(n)) }
func fmtInt(n int) string {
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

// L'image Infisical tourne sous Flux (HelmRelease infisical), son tag est écrit dans les values.
func infisicalAction(t *testing.T, prs []RepoPR, repos string, latest string) Action {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:inf", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	flux := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "infisical", Workload: "Deployment/infisical-infisical-standalone-infisical", Container: "infisical", Release: "infisical", Chart: "infisical-standalone"}
	must(t, st.SyncTargets(ctx, "infra.tooling.tooling-manager-01", []Target{
		{ID: "n/container:infisical/infisical", Kind: "container", Name: "infisical/infisical", Image: "infisical/infisical:v0.167.23", Source: "image:inf", Project: "infisical", Deploy: flux},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.ReplaceBumps(ctx, "infra", []Bump{{ID: "i1", Scope: "infra", Repo: "infra", File: infFile, Line: 20, Kind: "image", Name: "infisical/infisical",
		Current: "v0.167.23", Latest: latest, Owner: "infisical", Namespace: "infisical"}}))
	if repos != "" {
		must(t, st.SetMeta(ctx, MetaRepoCount, repos))
	}
	if len(prs) > 0 {
		must(t, st.ReplaceRepoPRs(ctx, "infra", prs))
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.Kind == ActImage {
			return a
		}
	}
	t.Fatalf("pas d'action d'image : %+v", plan.Actions)
	return Action{}
}

func joined(a Action) string { return strings.Join(a.Steps, "\n") }

func TestActionStepsMergeRenovatePR(t *testing.T) {
	a := infisicalAction(t, []RepoPR{infPR(457, "v0.167.28", nil)}, "1", "v0.167.28")
	s := joined(a)
	if !strings.Contains(s, "Fusionner la PR #457 : infisical/infisical v0.167.23 → v0.167.28 (`"+infFile+"` ligne 20)") {
		t.Errorf("étapes : %s", s)
	}
	if a.Command != "" || strings.Contains(s, "kubectl") || strings.Contains(s, "argonis bump apply") || strings.Contains(s, "rollout restart") {
		t.Errorf("ni commande ni kubectl quand une PR attend : %q\n%s", a.Command, s)
	}
	if len(a.Declared) != 1 || a.Declared[0].PR == nil || a.Declared[0].PR.Number != 457 || a.Declared[0].PR.State != "open" || a.Declared[0].PR.To != "v0.167.28" || len(a.Declared[0].PRs) != 1 {
		t.Errorf("declared : %+v", a.Declared)
	}
}

func TestActionStepsWarnWhenPRBehindLatest(t *testing.T) {
	a := infisicalAction(t, []RepoPR{infPR(457, "v0.167.28", nil)}, "1", "v0.168.0")
	if s := joined(a); !strings.Contains(s, "une version plus récente existe") || !strings.Contains(s, "v0.168.0") {
		t.Errorf("%s", s)
	}
}

func TestActionStepsPicksSmallestPRReachingLatest(t *testing.T) {
	a := infisicalAction(t, []RepoPR{infPR(457, "v0.167.28", nil), infPR(460, "v0.168.0", nil), infPR(461, "v0.169.0", nil)}, "1", "v0.168.0")
	d := a.Declared[0]
	if d.PR.Number != 460 || len(d.PRs) != 3 {
		t.Errorf("la PR la plus proche de la dernière version : %+v", d)
	}
}

func TestActionStepsConflictAndFailedCI(t *testing.T) {
	a := infisicalAction(t, []RepoPR{infPR(457, "v0.167.28", func(p *RepoPR) { p.Conflict, p.CI = true, "failure" })}, "1", "v0.167.28")
	s := joined(a)
	if !strings.Contains(s, "conflit") || !strings.Contains(s, "CI") || a.Declared[0].PR.State != "conflict" || a.Declared[0].PR.CI != "failure" {
		t.Errorf("%s / %+v", s, a.Declared[0].PR)
	}
	a = infisicalAction(t, []RepoPR{infPR(457, "v0.167.28", func(p *RepoPR) { p.Draft = true })}, "1", "v0.167.28")
	if a.Declared[0].PR.State != "draft" || !strings.Contains(joined(a), "brouillon") {
		t.Errorf("%s", joined(a))
	}
}

func TestMergedPRWaitsForDeploy(t *testing.T) {
	merged := infPR(448, "v0.167.28", func(p *RepoPR) { p.Merged, p.MergedAt = true, time.Now().Add(-2*time.Hour) })
	a := infisicalAction(t, []RepoPR{merged}, "1", "v0.167.28")
	s := joined(a)
	if !strings.Contains(s, "fusionnée, en attente du déploiement par Flux") || strings.Contains(s, "Fusionner la PR") || strings.Contains(s, "argonis bump apply") {
		t.Errorf("%s", s)
	}
	if len(a.Declared) == 0 || a.Declared[0].PR == nil || a.Declared[0].PR.State != "merged" {
		t.Errorf("%+v", a.Declared)
	}
}

func TestNoPRFallsBackToBumpApply(t *testing.T) {
	a := infisicalAction(t, nil, "1", "v0.167.28")
	if !strings.Contains(joined(a), "argonis bump apply infra --pr") || !strings.Contains(joined(a), "Écrit dans vos dépôts") {
		t.Errorf("%q\n%s", a.Command, joined(a))
	}
}

func TestNoRepoMentionsConnector(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:inf", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(t, st.SyncTargets(ctx, "srv", []Target{{ID: "n/container:x", Kind: "container", Name: "x", Image: "infisical/infisical:v0.167.23", Source: "image:inf",
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Namespace: "infisical", Workload: "Deployment/x"}}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.Kind == ActImage {
			if !strings.Contains(joined(a), "Aucun dépôt connecté") {
				t.Errorf("%s", joined(a))
			}
			return
		}
	}
	t.Fatal("pas d'action d'image")
}

func TestAmbiguousDeclarationsSaySo(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:r", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(t, st.SyncTargets(ctx, "srv", []Target{{ID: "n/container:redis", Kind: "container", Name: "redis", Image: "redis:7-alpine", Source: "image:r",
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Namespace: "app", Workload: "Deployment/redis"}}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.ReplaceBumps(ctx, "a", []Bump{{ID: "a1", Scope: "a", Repo: "a", File: "x/redis.yaml", Line: 3, Kind: "image", Name: "redis", Current: "7-alpine", Latest: "8-alpine"}}))
	must(t, st.ReplaceBumps(ctx, "b", []Bump{{ID: "b1", Scope: "b", Repo: "b", File: "y/redis.yaml", Line: 9, Kind: "image", Name: "redis", Current: "7-alpine", Latest: "8-alpine"}}))
	must(t, st.SetMeta(ctx, MetaRepoCount, "2"))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.Kind == ActImage {
			if !a.DeclAmbiguous || len(a.Declared) != 2 || !strings.Contains(joined(a), "Plusieurs déclarations possibles") {
				t.Errorf("%+v\n%s", a.Declared, joined(a))
			}
			return
		}
	}
	t.Fatal("pas d'action d'image")
}

// Final #3 bis : avec une règle qui exclut la cible, la PR fusionnée n'est pas attribuée.
func TestMergedPRHonoursRepoMapRules(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	merged := infPR(448, "v0.167.28", func(p *RepoPR) { p.Merged, p.MergedAt = true, time.Now().Add(-time.Hour) })
	must(t, st.SetMeta(ctx, MetaRepoMap, "infra:flux/tooling/=*prod*"))
	idx := &bumpIndex{merged: []RepoPR{merged}, rules: ParseRepoMap("infra:flux/tooling/=*prod*")}
	var a Action
	a.addMerged(idx, &Finding{TargetID: "dev-inf", TargetName: "dev-inf"}, "infisical/infisical", "v0.167.23")
	if len(a.Declared) != 0 {
		t.Errorf("exclue par la règle : %+v", a.Declared)
	}
	a = Action{}
	a.addMerged(idx, &Finding{TargetID: "prod-inf", TargetName: "prod-inf"}, "infisical/infisical", "v0.167.23")
	if len(a.Declared) != 1 {
		t.Errorf("désignée par la règle : %+v", a.Declared)
	}
}

// Final #4 : les tags épinglés d'une action de chart suivent le même rattachement (espace de noms compris).
func TestPinnedValuesImageChecksNamespace(t *testing.T) {
	idx := &bumpIndex{}
	pins := []Bump{decl("infra", "a.yaml", "infisical", "autre-ns"), decl("infra", "b.yaml", "infisical", "infisical")}
	f := &Finding{Deploy: &report.Deploy{Manager: report.ManagerFluxHelm, Release: "infisical", Namespace: "infisical"}}
	var a Action
	a.addPins(idx, f, pins)
	if len(a.Declared) != 1 || a.Declared[0].File != "b.yaml" || a.DeclAmbiguous {
		t.Errorf("%+v", a.Declared)
	}
	twin := []Bump{decl("infra", "flux/staging/a.yaml", "infisical", "infisical"), decl("infra", "flux/prod/a.yaml", "infisical", "infisical")}
	a = Action{}
	a.addPins(idx, &Finding{Node: "srv", Deploy: f.Deploy}, twin)
	if !a.DeclAmbiguous || len(a.Declared) != 2 {
		t.Errorf("la même release dans deux clusters : ambiguë : %+v", a)
	}
}
