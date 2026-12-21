package store

import (
	"context"
	"testing"
)

// TestEachFindingKeepsTargetAndVuln : EachFinding respecte la cible et la faille du filtre,
// comme Findings. Sans cela, la liste des failles d'une cible montrait celles de tout le parc.
func TestEachFindingKeepsTargetAndVuln(t *testing.T) {
	ctx := context.Background()
	st := seedPriority(t)
	all, err := st.Findings(ctx, FindingFilter{All: true})
	must(t, err)
	if len(all) < 2 {
		t.Fatalf("jeu d'essai trop petit : %d constats", len(all))
	}
	targets, vulns := map[string]int{}, map[string]int{}
	for _, f := range all {
		targets[f.TargetID]++
		vulns[f.VulnID]++
	}
	if len(targets) < 2 {
		t.Fatalf("il faut au moins deux cibles, %d trouvée", len(targets))
	}
	count := func(f FindingFilter, ok func(*Finding) bool) int {
		t.Helper()
		n := 0
		must(t, st.EachFinding(ctx, f, func(x *Finding) {
			if !ok(x) {
				t.Errorf("filtre %+v : constat %s sur %s hors du filtre", f, x.VulnID, x.TargetID)
			}
			n++
		}))
		return n
	}
	for id, want := range targets {
		if got := count(FindingFilter{All: true, TargetID: id}, func(x *Finding) bool { return x.TargetID == id }); got != want {
			t.Errorf("cible %s : %d constats visités, %d attendus", id, got, want)
		}
	}
	for id, want := range vulns {
		if got := count(FindingFilter{All: true, VulnID: id}, func(x *Finding) bool { return x.VulnID == id }); got != want {
			t.Errorf("faille %s : %d constats visités, %d attendus", id, got, want)
		}
	}
	if got := count(FindingFilter{All: true, TargetID: "vps1/container:inconnue"}, func(*Finding) bool { return false }); got != 0 {
		t.Errorf("cible inconnue : %d constats visités, 0 attendu", got)
	}
}
