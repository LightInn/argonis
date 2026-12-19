package store

import (
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

func decl(scope, file, owner, ns string) Bump {
	return Bump{Scope: scope, File: file, Owner: owner, Namespace: ns, Kind: "image", Name: "x", Current: "1", Latest: "2"}
}

func TestDeclaredForFluxRelease(t *testing.T) {
	f := &Finding{FindingTarget: &FindingTarget{Node: "infra.tooling.tooling-manager-01", Deploy: &report.Deploy{Manager: report.ManagerFluxHelm, Release: "infisical", Namespace: "infisical"}}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}}
	cands := []Bump{
		decl("infra", "flux/staging/apps/infisical/helmrelease.yaml", "infisical", "infisical"),
		decl("infra", "flux/tooling/apps/other/helmrelease.yaml", "autre", "infisical"),
		decl("infra", "flux/tooling/apps/infisical/helmrelease.yaml", "infisical", "infisical"),
	}
	got, amb := declaredFor(f, cands, nil)
	// deux HelmRelease « infisical » (staging et tooling) : le segment de cluster tranche.
	if amb || len(got) != 1 || got[0].File != "flux/tooling/apps/infisical/helmrelease.yaml" {
		t.Fatalf("%+v amb=%v", got, amb)
	}
	f.Node = ""
	got, amb = declaredFor(f, cands[:2], nil)
	if amb || len(got) != 1 || got[0].Owner != "infisical" {
		t.Fatalf("le nom de release écarte les autres : %+v amb=%v", got, amb)
	}
}

func TestDeclaredForRepoMapRule(t *testing.T) {
	rules := ParseRepoMap("fluxcd-calebasse:apps/overlays/prod/=*prod*")
	cands := []Bump{
		decl("fluxcd-calebasse", "apps/overlays/dev/kustomization.yaml", "", ""),
		decl("fluxcd-calebasse", "apps/overlays/prod/kustomization.yaml", "", ""),
	}
	prod := &Finding{FindingTarget: &FindingTarget{TargetID: "docker:calebasse-prod-redis", TargetName: "calebasse-prod-redis", Node: "srv1"}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}}
	got, amb := declaredFor(prod, cands, rules)
	if amb || len(got) != 1 || got[0].File != "apps/overlays/prod/kustomization.yaml" {
		t.Fatalf("prod : %+v amb=%v", got, amb)
	}
	dev := &Finding{FindingTarget: &FindingTarget{TargetID: "docker:calebasse-dev-redis", TargetName: "calebasse-dev-redis", Node: "srv1"}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}}
	got, amb = declaredFor(dev, cands, rules)
	if len(got) != 1 || got[0].File != "apps/overlays/dev/kustomization.yaml" || amb {
		t.Fatalf("dev : la règle prod ne le concerne pas : %+v amb=%v", got, amb)
	}
}

func TestDeclaredForClusterPathSegment(t *testing.T) {
	f := &Finding{FindingTarget: &FindingTarget{Node: "infra.tooling.tooling-manager-01"}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}}
	cands := []Bump{decl("infra", "flux/tooling/apps/a.yaml", "", ""), decl("infra", "flux/staging/apps/a.yaml", "", "")}
	got, amb := declaredFor(f, cands, nil)
	if amb || len(got) != 1 || got[0].File != "flux/tooling/apps/a.yaml" {
		t.Fatalf("%+v amb=%v", got, amb)
	}
}

func TestDeclaredForAmbiguous(t *testing.T) {
	f := &Finding{FindingTarget: &FindingTarget{Node: "srv1", TargetName: "redis"}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}}
	cands := []Bump{decl("a", "x/redis.yaml", "", ""), decl("b", "y/redis.yaml", "", "")}
	got, amb := declaredFor(f, cands, nil)
	if !amb || len(got) != 2 {
		t.Fatalf("%+v amb=%v", got, amb)
	}
	if got, amb := declaredFor(f, cands[:1], nil); amb || len(got) != 1 {
		t.Fatalf("un seul candidat : jamais ambigu : %+v %v", got, amb)
	}
	if got, amb := declaredFor(f, nil, nil); amb || len(got) != 0 {
		t.Fatalf("aucun candidat : %+v %v", got, amb)
	}
}

func TestParseRepoMapRejectsBadLine(t *testing.T) {
	rules := ParseRepoMap("# commentaire\nbon:apps/prod/=*prod*\nsans-egal:apps\nsans-deux-points=*x*\n:vide=*y*\nrepo:=*z*\n")
	if len(rules) != 2 || rules[0] != (RepoMapRule{"bon", "apps/prod/", "*prod*"}) || rules[1] != (RepoMapRule{"repo", "", "*z*"}) {
		t.Fatalf("%+v", rules)
	}
}

func TestBumpKeepsOwnerAndNamespace(t *testing.T) {
	s := openTest(t)
	b := decl("infra", "h.yaml", "infisical", "infisical")
	b.ID = "i"
	b.Name = "infisical/infisical"
	if err := s.ReplaceBumps(t.Context(), "infra", []Bump{b}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Bumps(t.Context(), false)
	if len(got) != 1 || got[0].Owner != "infisical" || got[0].Namespace != "infisical" {
		t.Fatalf("%+v", got)
	}
}

// Final #2 : une seule candidate n'est pas rattachée sans vérification.
func TestDeclaredForSingleCandidateStillFiltered(t *testing.T) {
	rules := ParseRepoMap("fluxcd:apps/prod/=*prod*")
	staging := &Finding{FindingTarget: &FindingTarget{TargetID: "staging-pg", TargetName: "staging-pg"}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}}
	got, _ := declaredFor(staging, []Bump{decl("fluxcd", "apps/prod/pg.yaml", "", "")}, rules)
	if len(got) != 0 {
		t.Errorf("la règle exclut la cible staging : %+v", got)
	}
	compose := &Finding{FindingTarget: &FindingTarget{Deploy: &report.Deploy{Manager: report.ManagerCompose}}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}}
	if got, _ := declaredFor(compose, []Bump{decl("infra", "flux/x.yaml", "", "")}, nil); len(got) != 0 {
		t.Errorf("une cible docker compose n'est pas déclarée dans un dépôt Flux : %+v", got)
	}
	flux := &Finding{FindingTarget: &FindingTarget{Deploy: &report.Deploy{Manager: report.ManagerFluxHelm, Release: "redis", Namespace: "db"}}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{}}
	if got, _ := declaredFor(flux, []Bump{decl("infra", "flux/x.yaml", "autre", "db")}, nil); len(got) != 0 {
		t.Errorf("release Flux connue et différente : %+v", got)
	}
	if got, _ := declaredFor(flux, []Bump{decl("infra", "flux/x.yaml", "redis", "db")}, nil); len(got) != 1 {
		t.Errorf("même release : %+v", got)
	}
}
