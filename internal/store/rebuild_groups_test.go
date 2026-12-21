package store

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// Trois projets construits sur la même image Debian (mêmes paquets aux mêmes versions) ont un
// seul geste de reconstruction qui les nomme ; un quatrième, sur une autre base, garde le sien.
// Les compteurs du plan ne changent pas, et le filtre par projet trouve le geste commun.
func TestRebuildsOnTheSameBaseAreOneAction(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	var targets []Target
	for _, p := range []string{"studio", "qg", "tutor", "solo"} {
		src := "image:" + p
		ssl := "3.0.1"
		if p == "solo" {
			ssl = "3.0.0"
		}
		must(t, st.ReplacePackages(ctx, src, []Pkg{
			{Ecosystem: "Debian:12", Name: "openssl", Version: ssl, Location: "var/lib/dpkg/status"},
			{Ecosystem: "Debian:12", Name: "libc6", Version: "2.36-9", Location: "var/lib/dpkg/status"},
		}, ""))
		targets = append(targets, Target{
			ID: "vps1/container:" + p, Kind: "container", Name: p + "-app", Image: p + ":main", Source: src,
			CoolifyName: p, CoolifyProject: p, CoolifyGit: "me/" + p + " main",
		})
	}
	must(t, st.SyncTargets(ctx, "vps1", targets, ""))
	for _, v := range []string{"DEBIAN-SSL", "DEBIAN-SSL0", "DEBIAN-LIBC"} {
		must(t, st.UpsertVuln(ctx, Vuln{ID: v, Severity: "HIGH", Score: 7.5}))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-SSL", Fixed: "3.0.2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.0"}, []PkgVuln{{VulnID: "DEBIAN-SSL0", Fixed: "3.0.2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "libc6", "2.36-9"}, []PkgVuln{{VulnID: "DEBIAN-LIBC", Fixed: "2.36-10"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	r := byKind(plan, ActRebuild)
	if len(r) != 2 {
		t.Fatalf("deux reconstructions attendues : %+v", r)
	}
	var group, solo Action
	for _, a := range r {
		if len(a.Projects) > 0 {
			group = a
		} else {
			solo = a
		}
	}
	if group.Title != "Reconstruire 3 projets sur une base Debian à jour" || !slices.Equal(group.Projects, []string{"qg", "studio", "tutor"}) ||
		len(group.Targets) != 3 || group.Fixes != 2 || !strings.HasPrefix(group.ID, "rebuild|base:") {
		t.Errorf("geste commun : %+v", group)
	}
	if !strings.Contains(strings.Join(group.Steps, "\n"), "mêmes paquets vulnérables : qg, studio, tutor") {
		t.Errorf("étapes : %v", group.Steps)
	}
	if solo.Title != "Reconstruire l'image de solo sur une base à jour" || solo.Fixes != 2 {
		t.Errorf("autre base : %+v", solo)
	}
	if plan.Fixable != 3 || plan.Open != 3 {
		t.Errorf("compteurs : open %d, fixable %d", plan.Open, plan.Fixable)
	}
	only, err := st.Actions(ctx, "tutor", "")
	must(t, err)
	if len(only.Actions) != 1 || only.Actions[0].ID != group.ID {
		t.Errorf("filtre par projet : %+v", only.Actions)
	}
}
