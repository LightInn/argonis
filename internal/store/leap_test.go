package store

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
)

const elasticFile = "flux/apps/elastic/elasticsearch.yaml"

// elasticPlan : Elasticsearch et Kibana 8.19.5 dans un cluster, écrits dans un dépôt GitOps, la 9.4.2
// publiée ; series : la dernière 8.19 connue ("" : inconnue) ; prTo : la version que montent les PR
// de Renovate, au CI vert ("" : aucune PR). Une faille exploitée rend les deux gestes pertinents.
func elasticPlan(t *testing.T, series, prTo string, kev bool) ActionPlan {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2026-1"}}))
	if kev {
		must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-1"}}))
	}
	var targets []Target
	var bumps []Bump
	var prs []RepoPR
	var verified []LatestVersion
	for i, n := range []string{"kibana", "elasticsearch"} {
		image := "docker.elastic.co/" + n + "/" + n
		must(t, st.ReplacePackages(ctx, "image:"+n, []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
		targets = append(targets, Target{
			ID: "n1/container:" + n, Kind: "container", Name: n, Image: image + ":8.19.5", Source: "image:" + n, Project: "elastic",
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerFluxKust, Namespace: "elastic", Workload: "Deployment/" + n, Container: n, Release: "elastic", Cluster: "prod"},
		})
		bumps = append(bumps, Bump{ID: "b-" + n, Scope: "infra", Repo: "infra", File: elasticFile, Line: 10 + i, Kind: "image", Name: image, Current: "8.19.5", Latest: "9.4.2", URL: "https://github.com/elastic/" + n + "/releases"})
		if prTo != "" {
			prs = append(prs, RepoPR{
				Scope: "infra", Number: 31 + i, Title: "update " + n, URL: "https://github.com/o/infra/pull/3" + itoa(1+i), CI: "success", UpdatedAt: time.Now(),
				Changes: []PRChange{{File: elasticFile, Old: "8.19.5", New: prTo, Context: "image: " + image + ":8.19.5"}},
			})
		}
		verified = append(verified, LatestVersion{Kind: "image", Name: image, Current: "8.19.5", Latest: "9.4.2", Series: series})
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.SyncTargets(ctx, "n1", targets, ""))
	must(t, st.ReplaceBumps(ctx, "infra", bumps))
	must(t, st.ReplaceLatestVersions(ctx, "conteneurs", verified))
	must(t, st.SetMeta(ctx, MetaRepoCount, "1"))
	must(t, st.ReplaceRepoPRs(ctx, "infra", prs))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 2 {
		t.Fatalf("deux gestes attendus : %+v", plan.Actions)
	}
	return plan
}

// Une PR majeure au CI vert n'est jamais « à fusionner maintenant » : elle se prépare.
func TestMajorPRIsNeverReady(t *testing.T) {
	plan := elasticPlan(t, "8.19.5", "9.4.2", true)
	if n := ReadyCount(plan.Actions); n != 0 {
		t.Errorf("aucune PR majeure n'est prête : %d", n)
	}
	for _, a := range plan.Actions {
		if a.Relevant == 0 || a.ReadyToMerge() || !a.ToPrepare() || a.Leap() != bump.Major || a.LeapLabel() != "majeure" || a.To != "" || !a.SeriesChange {
			t.Errorf("geste : %+v", a)
		}
		s := joined(a)
		if strings.Contains(s, "Fusionner la PR") || !strings.Contains(s, "à préparer, pas à fusionner d'un clic") || a.Command != "" {
			t.Errorf("étapes : %s", s)
		}
		if !slices.ContainsFunc(a.Links, func(l ActionLink) bool { return l.Label == "Notes de version" }) {
			t.Errorf("lien vers les notes de version : %+v", a.Links)
		}
	}
}

// Une version plus récente dans la série : c'est elle qui est proposée, même écrite dans un dépôt.
func TestDeclaredImageStaysInSeries(t *testing.T) {
	for _, a := range elasticPlan(t, "8.19.9", "", true).Actions {
		d := a.Declared[0]
		if a.To != "8.19.9" || a.NextSeries != "9.4.2" || a.ToPrepare() || a.Leap() != bump.Patch || d.Latest != "8.19.9" || !d.CanOpenPR() {
			t.Errorf("geste : %+v", a)
		}
		if strings.Contains(a.Command, "bump apply") || !strings.Contains(joined(a), "8.19.5 → 8.19.9") {
			t.Errorf("la dernière version ne s'écrit pas : %q %s", a.Command, joined(a))
		}
	}
}

// « À fusionner maintenant » demande une faille qui vous concerne ; Elasticsearch passe avant Kibana.
func TestReadyNeedsARelevantVuln(t *testing.T) {
	if n := ReadyCount(elasticPlan(t, "8.19.9", "8.19.9", false).Actions); n != 0 {
		t.Errorf("rien de pertinent : %d prêtes", n)
	}
	plan := elasticPlan(t, "8.19.9", "8.19.9", true)
	if n := ReadyCount(plan.Actions); n != 2 {
		t.Fatalf("deux PR de correctif prêtes : %d", n)
	}
	es, kb := plan.Actions[0], plan.Actions[1]
	if !strings.HasSuffix(es.Image, "elasticsearch") || !slices.Equal(kb.Wait, []string{es.ID}) || len(es.Wait) != 0 {
		t.Errorf("ordre : %s puis %s (%v)", es.Title, kb.Title, kb.Wait)
	}
	if !strings.HasPrefix(kb.Steps[0], "Après Elasticsearch") {
		t.Errorf("l'ordre est dit : %q", kb.Steps[0])
	}
}

func TestLeapOf(t *testing.T) {
	for _, c := range [][3]string{
		{"8.19.5", "9.0.0", bump.Major},
		{"1.2.3", "1.3.0", bump.Minor},
		{"1.2.3", "1.2.4", bump.Patch},
		{"0.4.1", "0.5.0", bump.Major},
		{"latest", "1.0.0", ""},
		{"2.0.0", "1.0.0", ""},
		{"1.2.3.4", "1.2.3.5", bump.Patch},
	} {
		if got := leapOf(c[0], c[1]); got != c[2] {
			t.Errorf("%s → %s : %q, attendu %q", c[0], c[1], got, c[2])
		}
	}
}
