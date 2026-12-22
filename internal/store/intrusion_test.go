package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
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
	l, err := s.IntrusionSignals(context.Background(), WholeFleet, node, false)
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
	n, err := s.IntrusionNodes(context.Background(), WholeFleet)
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
	all, _ := s.IntrusionSignals(context.Background(), WholeFleet, "", true)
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
	got, err := s.AcceptedIntrusions(context.Background(), WholeFleet, "")
	if err != nil || len(got) != 1 || got[0].Status != "false_positive" || got[0].StatusNote != "test" || len(openSignals(t, s, "")) != 0 {
		t.Fatalf("%+v, %v", got, err)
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

// Le classement (attendu ou à regarder) est gardé avec la référence en attente, et la liste
// se sépare en deux sans perdre d'élément.
func TestPendingBaselineKeepsClassification(t *testing.T) {
	s := openTest(t)
	exp := stObs("c", "a", "fa")
	exp.Expected, exp.Reason = true, "livré par le paquet sudo, non modifié"
	rev := stObs("c", "b", "fb")
	rev.Reason = "aucun paquet ne l'a livré tel quel"
	record(t, s, "n1", ranOK("c"), t0, exp, rev)
	p, err := s.PendingBaseline(context.Background(), "n1")
	if err != nil || len(p) != 2 {
		t.Fatalf("%v %v", p, err)
	}
	review, expected := SplitPending(p)
	if len(review) != 1 || review[0].Key != "b" || review[0].Reason != rev.Reason ||
		len(expected) != 1 || expected[0].Key != "a" || !expected[0].Expected || expected[0].Reason != exp.Reason {
		t.Fatalf("à regarder %+v, attendus %+v", review, expected)
	}
	// un passage suivant qui reclasse (base de paquets illisible ce jour-là) met la raison à jour
	exp.Expected, exp.Reason = false, "origine inconnue"
	record(t, s, "n1", ranOK("c"), t0.Add(time.Hour), exp, rev)
	p, _ = s.PendingBaseline(context.Background(), "n1")
	if _, e := SplitPending(p); len(e) != 0 {
		t.Fatalf("le classement doit suivre le dernier passage : %+v", p)
	}
}

// L'empreinte de la liste ne dépend ni de l'ordre d'affichage ni du classement : une page qui
// montre d'abord les éléments à regarder valide la même liste, et un reclassement ne rend pas
// la liste « périmée ».
func TestPendingDigestStable(t *testing.T) {
	a := BaselineEntry{Check: "comptes", Key: "user:root", Fingerprint: "0:0", Title: "Compte root"}
	b := BaselineEntry{Check: "cron", Key: "cron:/etc/crontab", Fingerprint: "sha256:1", Path: "/etc/crontab", Expected: true, Reason: "paquet cron"}
	c := BaselineEntry{Check: "ports", Key: "tcp:0.0.0.0:22", Fingerprint: "tcp:0.0.0.0:22"}
	d := PendingDigest([]BaselineEntry{a, b, c})
	if d2 := PendingDigest([]BaselineEntry{c, a, b}); d2 != d {
		t.Fatal("l'ordre ne doit pas changer l'empreinte")
	}
	b2 := b
	b2.Expected, b2.Reason, b2.Title = false, "", "autre libellé"
	if PendingDigest([]BaselineEntry{a, b2, c}) != d {
		t.Fatal("le classement et le libellé ne doivent pas changer l'empreinte")
	}
	c2 := c
	c2.Fingerprint = "autre"
	if PendingDigest([]BaselineEntry{a, b, c2}) == d || PendingDigest([]BaselineEntry{a, b}) == d {
		t.Fatal("un élément changé ou retiré doit changer l'empreinte")
	}
	// valider avec l'empreinte d'une liste affichée dans un autre ordre
	s := openTest(t)
	exp := stObs("c", "a", "fa")
	exp.Expected = true
	record(t, s, "n1", ranOK("c"), t0, stObs("c", "b", "fb"), exp)
	p, _ := s.PendingBaseline(context.Background(), "n1")
	review, expected := SplitPending(p)
	if err := s.ValidateIntrusionBaseline(context.Background(), "n1", PendingDigest(append(review, expected...)), t0); err != nil {
		t.Fatal(err)
	}
}

func TestIntrusionClassifyUntilValidated(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if on, err := s.IntrusionClassify(ctx, "n1"); err != nil || !on {
		t.Fatalf("machine jamais vue : classer (%v, %v)", on, err)
	}
	record(t, s, "n1", ranOK("c"), t0, stObs("c", "a", "fa"))
	if on, _ := s.IntrusionClassify(ctx, "n1"); !on {
		t.Fatal("référence en attente : classer")
	}
	validateAll(t, s, "n1", t0)
	if on, _ := s.IntrusionClassify(ctx, "n1"); on {
		t.Fatal("référence validée : ne plus lire la base de paquets")
	}
	record(t, s, "n1", ranOK("c", "nouveau"), t0.Add(time.Hour), stObs("c", "a", "fa"), stObs("nouveau", "x", "fx"))
	if on, _ := s.IntrusionClassify(ctx, "n1"); !on {
		t.Fatal("un nouveau contrôle attend sa validation : classer")
	}
}

func TestIntrusionRunKeepsUnavailable(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	err := s.SaveIntrusionRun(ctx, IntrusionRun{
		Node: "n1", StartedAt: t0, FinishedAt: t0, OK: true,
		Unavailable: map[string]string{"connexions-ssh": "rien à lire"},
	})
	if err != nil {
		t.Fatal(err)
	}
	n := s.mustNodes(t)
	if n[0].LastRun == nil || n[0].LastRun.Unavailable["connexions-ssh"] != "rien à lire" || len(n[0].LastRun.Unreadable) != 0 {
		t.Fatalf("%+v", n[0].LastRun)
	}
}

// Une base d'avant le classement s'ouvre : sa référence en attente reste lisible, à regarder.
func TestMigrateIntrusionClassification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE intrusion_baselines (node TEXT NOT NULL, check_id TEXT NOT NULL, key TEXT NOT NULL, fingerprint TEXT NOT NULL,
			title TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0, mtime TEXT NOT NULL DEFAULT '',
			first_seen TEXT NOT NULL, validated_at TEXT NOT NULL DEFAULT '', PRIMARY KEY (node, check_id, key))`,
		`CREATE TABLE intrusion_runs (node TEXT PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT NOT NULL, ok INTEGER NOT NULL,
			incomplete INTEGER NOT NULL DEFAULT 0, unreadable TEXT NOT NULL DEFAULT '{}', skipped TEXT NOT NULL DEFAULT '[]',
			files INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, cpu_ms INTEGER NOT NULL DEFAULT 0, message TEXT NOT NULL DEFAULT '')`,
		`INSERT INTO intrusion_baselines(node,check_id,key,fingerprint,first_seen) VALUES ('n1','c','a','fa','2026-12-01T00:00:00Z')`,
		`INSERT INTO intrusion_runs(node,started_at,finished_at,ok) VALUES ('n1','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z',1)`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	st, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	p, err := st.PendingBaseline(context.Background(), "n1")
	if err != nil || len(p) != 1 || p[0].Expected {
		t.Fatalf("%+v %v", p, err)
	}
	n := st.mustNodes(t)
	if n[0].LastRun == nil || len(n[0].LastRun.Unavailable) != 0 {
		t.Fatalf("%+v", n[0].LastRun)
	}
}

// Ce que plusieurs machines ont à l'identique (même contrôle, même clé, même empreinte) se
// relit une fois ; une même clé au contenu différent reste propre à chaque machine, et les
// éléments attendus n'entrent pas dans la relecture.
func TestSharePending(t *testing.T) {
	e := func(key, fp string, expected bool) BaselineEntry {
		return BaselineEntry{Check: "comptes", Key: key, Title: key, Fingerprint: fp, Expected: expected}
	}
	shared, own := SharePending(map[string][]BaselineEntry{
		"web-2": {e("user:root", "r", false), e("user:debian", "d", false), e("group:audio", "a", false), e("user:daemon", "x", true)},
		"web-1": {e("group:audio", "a", false), e("user:root", "r", false), e("user:debian", "d2", false), e("user:daemon", "x", true)},
		"db-1":  {e("user:root", "r", false), e("user:pg", "p", false)},
	})
	if len(shared) != 2 || shared[0].Key != "user:root" || strings.Join(shared[0].Nodes, ",") != "db-1,web-1,web-2" ||
		shared[1].Key != "group:audio" || strings.Join(shared[1].Nodes, ",") != "web-1,web-2" {
		t.Fatalf("partagés : %+v", shared)
	}
	if len(own["web-1"]) != 1 || own["web-1"][0].Fingerprint != "d2" || len(own["web-2"]) != 1 || own["web-2"][0].Fingerprint != "d" ||
		len(own["db-1"]) != 1 || own["db-1"][0].Key != "user:pg" {
		t.Fatalf("propres : %+v", own)
	}
}

// Une machine n'est saine qu'avec un passage complet, récent, sa référence validée et aucun
// signal ; le résumé du parc compte chaque machine une fois.
func TestFleetStates(t *testing.T) {
	now := time.Now()
	ok := &IntrusionRun{OK: true, FinishedAt: now.Add(-time.Hour)}
	cases := []struct {
		n      IntrusionNode
		active int
		want   string
	}{
		{IntrusionNode{Validated: true, LastRun: ok}, 0, StateHealthy},
		{IntrusionNode{Validated: true, LastRun: ok}, 2, StateWatch},
		{IntrusionNode{Validated: true}, 0, StateUnverified},
		{IntrusionNode{Validated: true, LastRun: &IntrusionRun{OK: true, Incomplete: true, FinishedAt: now}}, 0, StateUnverified},
		{IntrusionNode{Validated: true, LastRun: &IntrusionRun{OK: true, Unreadable: map[string]string{"ports": "x"}, FinishedAt: now}}, 0, StateUnverified},
		{IntrusionNode{Validated: true, LastRun: &IntrusionRun{OK: true, FinishedAt: now.Add(-40 * time.Hour)}}, 0, StateUnverified},
		{IntrusionNode{Validated: true, LastRun: &IntrusionRun{OK: true, Unavailable: map[string]string{"connexions-ssh": "x"}, FinishedAt: now}}, 0, StateHealthy},
		{IntrusionNode{Baseline: true, LastRun: ok}, 0, StatePending},
		// Surveillée : chaque contrôle validé, des éléments attendent encore (QA 7 : comptée « à valider »).
		{IntrusionNode{Baseline: true, Monitored: true, Pending: 12, LastRun: ok}, 0, StateMonitored},
	}
	var f Fleet
	for i, c := range cases {
		got := c.n.State(c.active, now)
		if got != c.want {
			t.Errorf("cas %d : %s, attendu %s", i, got, c.want)
		}
		f.Add(got)
	}
	if s := f.Summary(); s != "2 machines saines, 1 surveillée, 1 à regarder, 4 non vérifiées, 1 à valider" {
		t.Errorf("résumé : %q", s)
	}
	if s := (&Fleet{Watch: 1, Unverified: 1}).Summary(); s != "1 machine à regarder, 1 non vérifiée" {
		t.Errorf("résumé : %q", s)
	}
}

// Valider plusieurs références : toutes ou aucune.
func TestValidateIntrusionBaselinesAllOrNothing(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	record(t, s, "n1", ranOK("c"), t0, stObs("c", "a", "fa"))
	record(t, s, "n2", ranOK("c"), t0, stObs("c", "a", "fa"))
	digest := func(n string) string {
		p, _ := s.PendingBaseline(ctx, n)
		return PendingDigest(p)
	}
	err := s.ValidateIntrusionBaselines(ctx, []NodeDigest{{Node: "n1", Digest: digest("n1")}, {Node: "n2", Digest: "périmée"}}, t0)
	if !errors.Is(err, ErrStale) || !strings.Contains(err.Error(), "n2") {
		t.Fatalf("liste changée : %v", err)
	}
	if nodes, _ := s.IntrusionNodes(ctx, WholeFleet); nodes[0].Validated || nodes[1].Validated {
		t.Fatal("rien ne doit être validé quand une liste a changé")
	}
	if err := s.ValidateIntrusionBaselines(ctx, []NodeDigest{{Node: "n1", Digest: digest("n1")}, {Node: "n2", Digest: digest("n2")}}, t0); err != nil {
		t.Fatal(err)
	}
	if nodes, _ := s.IntrusionNodes(ctx, WholeFleet); !nodes[0].Validated || !nodes[1].Validated {
		t.Fatal("les deux références doivent être validées")
	}
}

// Un écart dit ce qui a changé, avant → après, et le paquet du fichier ; accepté (« c'est
// moi »), il entre dans la référence avec son état, lisible au prochain écart.
func TestIntrusionDeltaReadable(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	conf := stObs("sudoers", "sudoers:/etc/sudoers", "f1")
	conf.Path, conf.Size, conf.ModTime = "/etc/sudoers", 32, t0
	conf.Reason, conf.Package, conf.Expected = "livré par le paquet sudo, non modifié", "sudo", true
	gone := stObs("sudoers", "sudoers:/etc/sudoers.d/README", "f2")
	record(t, s, "n1", ranOK("sudoers"), t0, conf, gone)
	validateAll(t, s, "n1", t0)

	mod := conf
	mod.Fingerprint, mod.Size, mod.ModTime = "f3", 63, t0.Add(48*time.Hour)
	mod.Reason, mod.Expected = "fichier du paquet sudo, modifié depuis son installation", false
	added := stObs("sudoers", "sudoers:/etc/sudoers.d/evil", "f4")
	added.Detail = "debian ALL=(ALL) NOPASSWD: ALL"
	record(t, s, "n1", ranOK("sudoers"), t0.Add(48*time.Hour), mod, added)
	sigs, _ := s.IntrusionSignals(ctx, WholeFleet, "n1", false)
	by := map[string]IntrusionSignal{}
	for _, g := range sigs {
		by[g.Change] = g
	}
	m := by["modified"]
	if m.Before != "livré par le paquet sudo, non modifié · 32 octets, modifié le 16/12/2026 à 03:00 UTC" ||
		m.After != "fichier du paquet sudo, modifié depuis son installation · 63 octets, modifié le 18/12/2026 à 03:00 UTC" || m.Package != "sudo" || m.Path != "/etc/sudoers" {
		t.Fatalf("modifié : %+v", m)
	}
	if a := by["added"]; a.Before != "absent" || a.After != "debian ALL=(ALL) NOPASSWD: ALL" {
		t.Fatalf("ajouté : %+v", a)
	}
	if r := by["removed"]; r.After != "absent" || r.Before == "" {
		t.Fatalf("disparu : %+v", r)
	}
	// « C'est moi » : la référence reprend l'état accepté.
	if err := s.TriageIntrusion(ctx, m.ID, "accepted", "c'est moi", t0.Add(49*time.Hour)); err != nil {
		t.Fatal(err)
	}
	again := mod
	again.Fingerprint, again.Detail = "f5", ""
	record(t, s, "n1", ranOK("sudoers"), t0.Add(72*time.Hour), again, added)
	sigs, _ = s.IntrusionSignals(ctx, WholeFleet, "n1", false)
	for _, g := range sigs {
		if g.Change == "modified" && !strings.HasPrefix(g.Before, "fichier du paquet sudo, modifié depuis son installation") {
			t.Fatalf("après acceptation, l'avant doit être l'état accepté : %+v", g)
		}
	}
}

// Une règle absolue ne s'accepte (ni ne se dit fausse) qu'avec une justification écrite.
func TestTriageRuleNeedsNote(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	rule := stObs("comptes", "uid0:toor", "")
	rule.Kind, rule.Severity = "rule", "critique"
	sigs := record(t, s, "n1", ranOK("comptes"), t0, rule)
	id := sigs[0].ID
	for _, st := range []string{"accepted", "false_positive"} {
		if err := s.TriageIntrusion(ctx, id, st, "  ", t0); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s sans note : %v", st, err)
		}
	}
	if err := s.TriageIntrusion(ctx, id, "in_progress", "", t0); err != nil {
		t.Fatalf("en cours sans note : %v", err)
	}
	if err := s.TriageIntrusion(ctx, id, "accepted", "compte de secours voulu, voir ticket 12", t0); err != nil {
		t.Fatal(err)
	}
}

// lotObs : une observation à relire avec sa raison (celle qui range l'élément dans son lot).
func lotObs(check, key, fp, path, reason string) IntrusionObs {
	o := stObs(check, key, fp)
	o.Path, o.Reason = path, reason
	return o
}

const writtenReason = "aucun paquet ne l'a livré tel quel : écrit sur cette machine"

// filledPass : un passage sur un serveur déjà rempli, avec des extras.
func filledPass(t *testing.T, s *Store, at time.Time, extra ...IntrusionObs) {
	t.Helper()
	obs := append([]IntrusionObs{
		lotObs("connexions-ssh", "ssh:alice@203.0.113.1", "ssh:alice@203.0.113.1", "", "connexion réussie"),
		lotObs("connexions-ssh", "ssh:alice@203.0.113.2", "ssh:alice@203.0.113.2", "", "connexion réussie"),
		lotObs("cron", "cron:/etc/cron.d/backup", "f1", "/etc/cron.d/backup", writtenReason),
		lotObs("cron", "cron:/etc/cron.d/certbot", "f2", "/etc/cron.d/certbot", writtenReason),
		lotObs("cles-ssh", "key:root:SHA256:x", "SHA256:x", "/root/.ssh/authorized_keys", "clé sans provenance connue"),
	}, extra...)
	record(t, s, "n1", map[string]bool{"connexions-ssh": false, "cron": true, "cles-ssh": true}, at, obs...)
}

func lotByID(t *testing.T, lots []PendingLot, id string) PendingLot {
	t.Helper()
	for _, l := range lots {
		if l.ID == id {
			return l
		}
	}
	t.Fatalf("lot %s absent", id)
	return PendingLot{}
}

// Validation par lots : les lots cochés sont validés, le reste attend sans empêcher la
// surveillance ; laissé de côté, un élément qui change signale, et ce qui apparaît ensuite est
// un ajout ordinaire.
func TestValidateIntrusionLotsPartial(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	filledPass(t, s, t0)
	pend, _ := s.PendingBaseline(ctx, "n1")
	lots := PendingLots(pend)
	if len(lots) != 3 || lots[2].ID != "seul:cles-ssh:key:root:SHA256:x" || !lots[2].Single {
		t.Fatalf("lots : %+v", lots)
	}
	ssh, cron := lotByID(t, lots, "ssh:alice"), lotByID(t, lots, "ecrits:/etc/cron.d")
	if ssh.Title != "Connexions SSH de alice depuis 2 adresses" || cron.Title != "2 fichiers écrits sur place dans /etc/cron.d" {
		t.Errorf("titres : %q, %q", ssh.Title, cron.Title)
	}
	if err := s.ValidateIntrusionBaselines(ctx, []NodeDigest{
		{Node: "n1", Keys: ssh.Keys(), Digest: ssh.Digest}, {Node: "n1", Keys: cron.Keys(), Digest: cron.Digest},
	}, t0); err != nil {
		t.Fatal(err)
	}
	nodes, _ := s.IntrusionNodes(ctx, WholeFleet)
	if n := nodes[0]; !n.Monitored || n.Validated || n.Pending != 1 {
		t.Fatalf("après validation partielle : %+v", n)
	}
	if n := nodes[0]; n.State(0, t0) != StateUnverified && n.State(0, t0) != StatePending {
		t.Fatalf("jamais saine tant qu'un élément attend : %s", n.State(0, t0))
	}
	// La clé laissée de côté change, une tâche apparaît : deux signaux, la machine est surveillée.
	key := lotObs("cles-ssh", "key:root:SHA256:x", "SHA256:y", "/root/.ssh/authorized_keys", "clé sans provenance connue")
	obs := []IntrusionObs{
		lotObs("connexions-ssh", "ssh:alice@203.0.113.1", "ssh:alice@203.0.113.1", "", "connexion réussie"),
		lotObs("connexions-ssh", "ssh:alice@203.0.113.2", "ssh:alice@203.0.113.2", "", "connexion réussie"),
		lotObs("cron", "cron:/etc/cron.d/backup", "f1", "/etc/cron.d/backup", writtenReason),
		lotObs("cron", "cron:/etc/cron.d/certbot", "f2", "/etc/cron.d/certbot", writtenReason),
		lotObs("cron", "cron:/etc/cron.d/miner", "f3", "/etc/cron.d/miner", writtenReason), key,
	}
	fresh := record(t, s, "n1", map[string]bool{"connexions-ssh": false, "cron": true, "cles-ssh": true}, t0.Add(24*time.Hour), obs...)
	got := map[string]string{}
	for _, g := range fresh {
		got[g.Key] = g.Change
	}
	if got["key:root:SHA256:x"] != "modified" || got["cron:/etc/cron.d/miner"] != "added" || len(fresh) != 2 {
		t.Fatalf("signaux : %v", got)
	}
	if pend, _ := s.PendingBaseline(ctx, "n1"); len(pend) != 1 || pend[0].Key != "key:root:SHA256:x" {
		t.Fatalf("seule la clé attend encore : %v", pend)
	}
}

// Un lot se valide tel qu'il a été vu : un élément apparu entre-temps dans sa famille, un
// contenu changé, une partie seulement du lot ou une clé qui n'est plus à relire refusent la
// validation, et rien n'est validé.
func TestValidateIntrusionLotStale(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	filledPass(t, s, t0)
	pend, _ := s.PendingBaseline(ctx, "n1")
	ssh := lotByID(t, PendingLots(pend), "ssh:alice")
	cron := lotByID(t, PendingLots(pend), "ecrits:/etc/cron.d")

	filledPass(t, s, t0.Add(time.Hour), lotObs("connexions-ssh", "ssh:alice@198.51.100.9", "ssh:alice@198.51.100.9", "", "connexion réussie"))
	err := s.ValidateIntrusionBaselines(ctx, []NodeDigest{{Node: "n1", Keys: ssh.Keys(), Digest: ssh.Digest}}, t0)
	if !errors.Is(err, ErrStale) || !strings.Contains(err.Error(), "Connexions SSH de alice") {
		t.Fatalf("un élément apparu dans le lot doit le refuser : %v", err)
	}
	for _, c := range []struct {
		name string
		nd   NodeDigest
	}{
		{"partie du lot", NodeDigest{Node: "n1", Keys: cron.Keys()[:1], Digest: PendingDigest(cron.Entries[:1])}},
		{"clé inconnue", NodeDigest{Node: "n1", Keys: append(cron.Keys(), "cron:/etc/cron.d/absent"), Digest: cron.Digest}},
		{"empreinte périmée", NodeDigest{Node: "n1", Keys: cron.Keys(), Digest: "périmée"}},
	} {
		if err := s.ValidateIntrusionBaselines(ctx, []NodeDigest{c.nd}, t0); !errors.Is(err, ErrStale) {
			t.Errorf("%s : %v", c.name, err)
		}
	}
	nodes, _ := s.IntrusionNodes(ctx, WholeFleet)
	if nodes[0].Monitored || nodes[0].Pending != 6 {
		t.Fatalf("rien ne doit être validé : %+v", nodes[0])
	}
}

// Un élément qui change de lot se relit dans son nouveau lot : le conteneur qui publiait 8080
// est parti et un autre programme y écoute. Les clés et l'empreinte gardées du lot Docker
// (par un client de l'API) ne valident ni ce lot amputé, ni un port devenu « seul » dont le
// contenu n'a pas changé.
func TestValidateIntrusionLotMemberMoved(t *testing.T) {
	const tcp8080, tcp9000 = "tcp:0.0.0.0:8080", "tcp:0.0.0.0:9000"
	docker := func(key, ctr string) IntrusionObs {
		return lotObs("ports", key, key, "", "publié par Docker pour le conteneur "+ctr+" (img:1)")
	}
	bare := lotObs("ports", tcp8080, tcp8080, "", "ouvert à tout le réseau : vérifiez que vous l'attendez")
	for _, c := range []struct {
		name         string
		before, then []IntrusionObs
	}{
		{"lot de deux", []IntrusionObs{docker(tcp8080, "app"), docker(tcp9000, "minio")}, []IntrusionObs{bare, docker(tcp9000, "minio")}},
		{"lot d'un seul", []IntrusionObs{docker(tcp8080, "app")}, []IntrusionObs{bare}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := openTest(t)
			ctx := context.Background()
			record(t, s, "n1", map[string]bool{"ports": true}, t0, c.before...)
			pend, _ := s.PendingBaseline(ctx, "n1")
			lot := lotByID(t, PendingLots(pend), "ports-docker")
			record(t, s, "n1", map[string]bool{"ports": true}, t0.Add(time.Hour), c.then...)
			err := s.ValidateIntrusionBaselines(ctx, []NodeDigest{{Node: "n1", Keys: lot.Keys(), Digest: lot.Digest}}, t0)
			if !errors.Is(err, ErrStale) {
				t.Fatalf("le port passé hors lot ne doit pas être validé avec l'ancien lot : %v", err)
			}
			if nodes, _ := s.IntrusionNodes(ctx, WholeFleet); nodes[0].Monitored {
				t.Fatal("rien ne doit être validé")
			}
		})
	}
}

// Une liste présente mais vide (« [] » reçu par l'API) n'est ni « toute la liste » ni
// « rien » : elle est refusée, et rien n'est validé, même avec la bonne empreinte.
func TestValidateIntrusionEmptySelection(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	filledPass(t, s, t0)
	pend, _ := s.PendingBaseline(ctx, "n1")
	digest := PendingDigest(pend)
	for _, nd := range []NodeDigest{
		{Node: "n1", Digest: digest, Only: []string{}},
		{Node: "n1", Digest: digest, Except: []string{}},
		{Node: "n1", Digest: digest, Keys: []string{}},
	} {
		if err := s.ValidateIntrusionBaselines(ctx, []NodeDigest{nd}, t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v : %v, ErrInvalid attendu", nd, err)
		}
	}
	nodes, _ := s.IntrusionNodes(ctx, WholeFleet)
	if nodes[0].Monitored || nodes[0].Pending != len(pend) {
		t.Fatalf("rien ne doit être validé : %+v", nodes[0])
	}
}
