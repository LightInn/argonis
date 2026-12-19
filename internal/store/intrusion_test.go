package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)

func stObs(check, key, fp string) IntrusionObs {
	return IntrusionObs{Check: check, Key: key, Kind: "state", Severity: "moyenne", Title: key, Fingerprint: fp, Path: "/p/" + key}
}

func ruleObs(check, key string) IntrusionObs {
	return IntrusionObs{Check: check, Key: key, Kind: "rule", Severity: "critique", Title: "règle " + key}
}

func ranOK(ids ...string) map[string]bool {
	m := map[string]bool{}
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func record(t *testing.T, s *Store, node string, ran map[string]bool, at time.Time, obs ...IntrusionObs) []IntrusionSignal {
	t.Helper()
	fresh, err := s.RecordIntrusion(context.Background(), node, ran, obs, at)
	if err != nil {
		t.Fatal(err)
	}
	return fresh
}

func openSignals(t *testing.T, s *Store, node string) []IntrusionSignal {
	t.Helper()
	l, err := s.IntrusionSignals(context.Background(), node, false)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// validated prépare une machine dont la référence {a,b} du contrôle "c" est validée.
func validated(t *testing.T, s *Store) {
	t.Helper()
	record(t, s, "n1", ranOK("c"), t0, stObs("c", "a", "fa"), stObs("c", "b", "fb"))
	validateAll(t, s, "n1", t0)
}

func TestFirstRunBaselinePendingNoSignals(t *testing.T) {
	s := openTest(t)
	fresh := record(t, s, "n1", ranOK("c"), t0, stObs("c", "a", "fa"), stObs("c", "b", "fb"))
	if len(fresh) != 0 || len(openSignals(t, s, "")) != 0 {
		t.Fatalf("aucun signal attendu au premier passage : %v", fresh)
	}
	p, _ := s.PendingBaseline(context.Background(), "n1")
	if len(p) != 2 {
		t.Fatalf("en attente : %v", p)
	}
	// un second passage, toujours non validé, ne signale rien non plus
	record(t, s, "n1", ranOK("c"), t0.Add(24*time.Hour), stObs("c", "a", "fa"), stObs("c", "x", "fx"))
	if len(openSignals(t, s, "")) != 0 {
		t.Fatal("tant que la référence n'est pas validée, aucun signal d'état")
	}
	if p, _ := s.PendingBaseline(context.Background(), "n1"); len(p) != 2 { // a et x ; b a disparu
		t.Fatalf("en attente : %v", p)
	}
}

func TestRuleSignalFiresWithoutBaseline(t *testing.T) {
	s := openTest(t)
	fresh := record(t, s, "n1", ranOK("c"), t0, ruleObs("c", "uid0:bob"), stObs("c", "a", "fa"))
	if len(fresh) != 1 || fresh[0].Change != "rule" || fresh[0].Severity != "critique" {
		t.Fatalf("fresh = %+v", fresh)
	}
	if n := s.mustNodes(t); n[0].Validated || n[0].Pending != 1 {
		t.Fatalf("la référence doit rester à valider : %+v", n[0])
	}
	// vu de nouveau : pas de nouvelle alerte
	if f := record(t, s, "n1", ranOK("c"), t0.Add(time.Hour), ruleObs("c", "uid0:bob"), stObs("c", "a", "fa")); len(f) != 0 {
		t.Fatalf("pas de nouvelle alerte : %+v", f)
	}
}

func (s *Store) mustNodes(t *testing.T) []IntrusionNode {
	t.Helper()
	n, err := s.IntrusionNodes(context.Background())
	if err != nil || len(n) == 0 {
		t.Fatalf("nodes = %v, %v", n, err)
	}
	return n
}

func TestValidateThenAddedModifiedRemoved(t *testing.T) {
	s := openTest(t)
	validated(t, s)
	f := record(t, s, "n1", ranOK("c"), t0.Add(time.Hour), stObs("c", "a", "CHANGED"), stObs("c", "z", "fz"))
	changes := map[string]string{}
	for _, x := range f {
		changes[x.Key] = x.Change
	}
	if changes["a"] != "modified" || changes["z"] != "added" || changes["b"] != "removed" || len(f) != 3 {
		t.Fatalf("fresh = %v", changes)
	}
}

func TestRemovalIgnoredWhenCheckHasNoRemoval(t *testing.T) {
	s := openTest(t)
	validated(t, s)
	f := record(t, s, "n1", map[string]bool{"c": false}, t0.Add(time.Hour), stObs("c", "a", "fa"))
	if len(f) != 0 {
		t.Fatalf("une disparition ne compte pas ici : %+v", f)
	}
}

func TestUnreadableCheckChangesNothing(t *testing.T) {
	s := openTest(t)
	validated(t, s)
	record(t, s, "n1", ranOK("c"), t0.Add(time.Hour), stObs("c", "a", "fa"), stObs("c", "b", "fb"), stObs("c", "z", "fz"))
	if len(openSignals(t, s, "")) != 1 {
		t.Fatal("un signal 'added' attendu")
	}
	// le contrôle n'a pas tourné : ni fermeture ni "removed"
	if f := record(t, s, "n1", map[string]bool{}, t0.Add(2*time.Hour)); len(f) != 0 {
		t.Fatalf("fresh = %+v", f)
	}
	if len(openSignals(t, s, "")) != 1 {
		t.Fatal("le signal doit rester ouvert quand le contrôle est impossible")
	}
}

func TestSignalClosesWhenBackToBaseline(t *testing.T) {
	s := openTest(t)
	validated(t, s)
	record(t, s, "n1", ranOK("c"), t0.Add(time.Hour), stObs("c", "a", "X"), stObs("c", "b", "fb"))
	if len(openSignals(t, s, "")) != 1 {
		t.Fatal("modified attendu")
	}
	record(t, s, "n1", ranOK("c"), t0.Add(2*time.Hour), stObs("c", "a", "fa"), stObs("c", "b", "fb"))
	if len(openSignals(t, s, "")) != 0 {
		t.Fatal("le signal doit se fermer au retour à la référence")
	}
	all, _ := s.IntrusionSignals(context.Background(), "", true)
	if len(all) != 1 || !all[0].Closed {
		t.Fatalf("historique : %+v", all)
	}
}

func TestRuleReappearsReopens(t *testing.T) {
	s := openTest(t)
	record(t, s, "n1", ranOK("c"), t0, ruleObs("c", "r"))
	record(t, s, "n1", ranOK("c"), t0.Add(time.Hour)) // disparue : close
	if len(openSignals(t, s, "")) != 0 {
		t.Fatal("la règle ne se vérifie plus : signal clos")
	}
	if f := record(t, s, "n1", ranOK("c"), t0.Add(2*time.Hour), ruleObs("c", "r")); len(f) != 1 {
		t.Fatalf("réapparition = nouvelle alerte : %+v", f)
	}
}

func TestAcceptMergesIntoBaseline(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	validated(t, s)
	f := record(t, s, "n1", ranOK("c"), t0.Add(time.Hour), stObs("c", "a", "fa"), stObs("c", "z", "fz"))
	byKey := map[string]IntrusionSignal{}
	for _, x := range f {
		byKey[x.Key] = x
	}
	must(t, s.TriageIntrusion(ctx, byKey["z"].ID, "accepted", "ajout légitime", t0))
	must(t, s.TriageIntrusion(ctx, byKey["b"].ID, "accepted", "retiré exprès", t0))
	if f := record(t, s, "n1", ranOK("c"), t0.Add(2*time.Hour), stObs("c", "a", "fa"), stObs("c", "z", "fz")); len(f) != 0 {
		t.Fatalf("plus rien à signaler après acceptation : %+v", f)
	}
	if len(openSignals(t, s, "")) != 0 {
		t.Fatalf("signaux ouverts : %+v", openSignals(t, s, ""))
	}
}

func TestTriageInvalidStatus(t *testing.T) {
	s := openTest(t)
	record(t, s, "n1", ranOK("c"), t0, ruleObs("c", "r"))
	id := openSignals(t, s, "")[0].ID
	if err := s.TriageIntrusion(context.Background(), id, "n'importe quoi", "", t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	must(t, s.TriageIntrusion(context.Background(), id, "false_positive", "test", t0))
	if got := openSignals(t, s, "")[0]; got.Status != "false_positive" || got.StatusNote != "test" {
		t.Fatalf("%+v", got)
	}
}

func TestNodesReportPendingAndValidated(t *testing.T) {
	s := openTest(t)
	record(t, s, "n1", ranOK("c"), t0, stObs("c", "a", "fa"))
	n := s.mustNodes(t)[0]
	if !n.Baseline || n.Validated || n.Pending != 1 {
		t.Fatalf("%+v", n)
	}
	validateAll(t, s, "n1", t0)
	n = s.mustNodes(t)[0]
	if !n.Baseline || !n.Validated || n.Pending != 0 {
		t.Fatalf("%+v", n)
	}
}

func TestNewCheckAfterValidationStaysPending(t *testing.T) {
	s := openTest(t)
	validated(t, s)
	// un contrôle jamais vu : sa référence est à valider, pas un déluge de signaux
	record(t, s, "n1", ranOK("c2"), t0.Add(time.Hour), stObs("c2", "k", "fk"))
	if len(openSignals(t, s, "")) != 0 {
		t.Fatal("un nouveau contrôle ne signale rien avant validation")
	}
	if n := s.mustNodes(t)[0]; n.Validated || n.Pending != 1 {
		t.Fatalf("%+v", n)
	}
}

func TestEmptyValidatedCheckSignalsFirstItem(t *testing.T) {
	s := openTest(t)
	record(t, s, "n1", ranOK("c"), t0) // contrôle terminé sans rien observer
	validateAll(t, s, "n1", t0)
	f := record(t, s, "n1", ranOK("c"), t0.Add(time.Hour), stObs("c", "k", "fk"))
	if len(f) != 1 || f[0].Change != "added" {
		t.Fatalf("un premier élément après validation d'un contrôle vide doit être signalé : %+v", f)
	}
}

func TestFileCacheOnlyValidated(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	o := stObs("c", "a", "fa")
	o.Size, o.ModTime = 12, t0
	record(t, s, "n1", ranOK("c"), t0, o)
	if c, _ := s.IntrusionFileCache(ctx, "n1"); len(c) != 0 {
		t.Fatalf("rien de validé : %v", c)
	}
	validateAll(t, s, "n1", t0)
	c, _ := s.IntrusionFileCache(ctx, "n1")
	if got := c["/p/a"]; got.Fingerprint != "fa" || got.Size != 12 || !got.ModTime.Equal(t0) {
		t.Fatalf("cache = %+v", c)
	}
}

func TestRunsKeepLastPerNode(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	must(t, s.SaveIntrusionRun(ctx, IntrusionRun{Node: "n1", StartedAt: t0, FinishedAt: t0.Add(time.Minute), OK: true, Files: 5}))
	must(t, s.SaveIntrusionRun(ctx, IntrusionRun{
		Node: "n1", StartedAt: t0.Add(time.Hour), FinishedAt: t0.Add(time.Hour + time.Minute), Incomplete: true,
		Unreadable: map[string]string{"ssh": "journal absent"}, Skipped: []string{"cron"}, Files: 9, CPUms: 12,
	}))
	n := s.mustNodes(t)
	if len(n) != 1 || n[0].LastRun == nil || n[0].LastRun.Files != 9 || !n[0].LastRun.Incomplete ||
		n[0].LastRun.Unreadable["ssh"] != "journal absent" || n[0].LastRun.Skipped[0] != "cron" || n[0].LastRun.CPUms != 12 {
		t.Fatalf("%+v", n)
	}
}

// validateAll valide ce qui est affiché (la liste en attente telle qu'elle est maintenant).
func validateAll(t *testing.T, s *Store, node string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	pend, err := s.PendingBaseline(ctx, node)
	must(t, err)
	must(t, s.ValidateIntrusionBaseline(ctx, node, PendingDigest(pend), now))
}

// Ce que l'utilisateur valide, c'est la liste qu'il a vue : un élément arrivé entre-temps
// (une clé posée par un attaquant) ne doit pas entrer dans la référence sans avoir été vu.
func TestValidateRefusesAListThatChanged(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	record(t, s, "n1", ranOK("c"), t0, stObs("c", "a", "fa"))
	seen, _ := s.PendingBaseline(ctx, "n1")
	digest := PendingDigest(seen)
	record(t, s, "n1", ranOK("c"), t0.Add(time.Hour), stObs("c", "a", "fa"), stObs("c", "evil", "fe")) // arrivé après l'affichage
	if err := s.ValidateIntrusionBaseline(ctx, "n1", digest, t0.Add(2*time.Hour)); !errors.Is(err, ErrStale) {
		t.Fatalf("err = %v, attendu ErrStale", err)
	}
	if n := s.mustNodes(t)[0]; n.Validated || n.Pending != 2 {
		t.Fatalf("rien ne doit être validé : %+v", n)
	}
	now, _ := s.PendingBaseline(ctx, "n1")
	if err := s.ValidateIntrusionBaseline(ctx, "n1", PendingDigest(now), t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
}
