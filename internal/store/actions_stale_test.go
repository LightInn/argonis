package store

import (
	"context"
	"strings"
	"testing"
)

// La vérification des versions est passée quand le runner était en 2.338.0 ; l'image a
// depuis été montée en 2.339.0 : cette « dernière version » est celle qui tourne.
func runnerAction(t *testing.T, checkedCurrent, latest string) Action {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:runner", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:runner", Kind: "container", Name: "runner", Image: "myoung34/github-runner:2.339.0", Source: "image:runner"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.ReplaceBumps(ctx, "conteneurs", []Bump{{
		ID: "|conteneur|image|myoung34/github-runner|", Scope: "conteneurs", File: "conteneur",
		Kind: "image", Name: "myoung34/github-runner", Current: checkedCurrent, Latest: latest,
	}}))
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

func TestActionImageIgnoresStaleLatest(t *testing.T) {
	// « dernière version » plus ancienne que celle qui tourne : vérification périmée, on n'en conclut rien
	// (le geste reste proposé, sans prétendre qu'une version plus récente existe).
	a := runnerAction(t, "2.338.0", "2.338.5")
	if a.To != "" || a.OnLatest || strings.Contains(joined(a), "version plus récente existe") {
		t.Errorf("to=%q onLatest=%v, étapes : %s", a.To, a.OnLatest, joined(a))
	}
}

// Quand la dernière version connue est celle qui tourne, il n'y a plus de geste : la faille corrigeable
// en amont attend l'éditeur.
func TestActionImageOnLatestLeavesTheList(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:runner", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:runner", Kind: "container", Name: "runner", Image: "myoung34/github-runner:2.339.0", Source: "image:runner"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.ReplaceBumps(ctx, "conteneurs", []Bump{{
		ID: "|conteneur|image|myoung34/github-runner|", Scope: "conteneurs", File: "conteneur",
		Kind: "image", Name: "myoung34/github-runner", Current: "2.338.0", Latest: "2.339.0",
	}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.Kind == ActImage {
			t.Errorf("l'image est à jour, aucune action d'image attendue : %+v", a)
		}
	}
	if plan.Fixable != 0 || plan.Waiting != 1 {
		t.Errorf("fixable=%d waiting=%d", plan.Fixable, plan.Waiting)
	}
}

func TestSameVersion(t *testing.T) {
	for _, c := range []struct {
		x, y string
		want bool
	}{{"v1.2.0", "1.2.0", true}, {"1.2.0", "1.2.0", true}, {"1.2.0", "1.2.1", false}, {"", "", false}, {"latest", "latest", false}, {"main", "latest", false}} {
		if got := sameVersion(c.x, c.y); got != c.want {
			t.Errorf("sameVersion(%q, %q) = %v", c.x, c.y, got)
		}
	}
}

func TestActionImageKeepsNewerLatest(t *testing.T) {
	a := runnerAction(t, "2.338.0", "2.339.1")
	if a.To != "2.339.1" || !strings.Contains(joined(a), "Une version plus récente existe : 2.339.1 (vous avez 2.339.0).") {
		t.Errorf("to=%q, étapes : %s", a.To, joined(a))
	}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		to, from string
		want     bool
	}{
		{"", "1.0", false},
		{"1.0", "1.0", false},
		{"1.0", "1.1", false},
		{"1.1", "1.0", true},
		{"v2.0.0", "v1.9.9", true},
		{"1.2", "latest", true},
		{"main", "latest", true},
	} {
		if got := newerVersion(c.to, c.from); got != c.want {
			t.Errorf("newerVersion(%q, %q) = %v", c.to, c.from, got)
		}
	}
}
