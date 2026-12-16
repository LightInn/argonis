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
	must(t, st.ReplaceBumps(ctx, "conteneurs", []Bump{{ID: "|conteneur|image|myoung34/github-runner|", Scope: "conteneurs", File: "conteneur",
		Kind: "image", Name: "myoung34/github-runner", Current: checkedCurrent, Latest: latest}}))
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
	for _, latest := range []string{"2.339.0", "2.338.5"} {
		a := runnerAction(t, "2.338.0", latest)
		if a.To != "" || strings.Contains(joined(a), "version plus récente existe") {
			t.Errorf("latest=%s : to=%q, étapes : %s", latest, a.To, joined(a))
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
		{"", "1.0", false}, {"1.0", "1.0", false}, {"1.0", "1.1", false}, {"1.1", "1.0", true},
		{"v2.0.0", "v1.9.9", true}, {"1.2", "latest", true}, {"main", "latest", true},
	} {
		if got := newerVersion(c.to, c.from); got != c.want {
			t.Errorf("newerVersion(%q, %q) = %v", c.to, c.from, got)
		}
	}
}
