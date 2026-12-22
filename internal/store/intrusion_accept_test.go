package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func keyRule() IntrusionObs {
	o := ruleObs("cles-ssh", "key:backup:SHA256:abc")
	o.Severity, o.Detail, o.Fingerprint = "haute", "compte backup, ssh-ed25519, options : command, restrict", "SHA256:abc opts1"
	return o
}

// Issue 46 : une règle acceptée avec sa justification sort de la liste active, reste close d'un
// passage à l'autre, et se rouvre si l'élément change ou revient après avoir disparu.
func TestAcceptedRuleEntersBaseline(t *testing.T) {
	s := openTest(t)
	ctx := WithActor(context.Background(), ActorPassword, "")
	ran := ranOK("cles-ssh")
	sigs := record(t, s, "srv", ran, t0, keyRule())
	must(t, s.TriageIntrusion(ctx, sigs[0].ID, StatusAccepted, "sauvegarde, posée par Ansible", t0))
	pass := func(h int, obs ...IntrusionObs) []IntrusionSignal {
		t.Helper()
		return record(t, s, "srv", ran, t0.Add(time.Duration(h)*time.Hour), obs...)
	}
	if f := pass(1, keyRule()); len(f) != 0 || len(openSignals(t, s, "srv")) != 0 {
		t.Fatalf("acceptée, elle ne signale plus : %+v", f)
	}
	acc, err := s.AcceptedIntrusions(ctx, WholeFleet, "srv")
	if err != nil || len(acc) != 1 || acc[0].StatusNote != "sauvegarde, posée par Ansible" || acc[0].DecidedBy != "mot de passe" || !acc[0].AcceptedAt.Equal(t0) {
		t.Fatalf("référentiel = %+v, %v", acc, err)
	}

	changed := keyRule()
	changed.Fingerprint, changed.Detail = "SHA256:abc opts2", "compte backup, ssh-ed25519"
	f := pass(2, changed)
	if len(f) != 1 || !f[0].Active() {
		t.Fatalf("restrict retiré : %+v", f)
	}
	if o := openSignals(t, s, "srv"); len(o) != 1 || !strings.Contains(o[0].StatusNote, "posée par Ansible") || !strings.Contains(o[0].StatusNote, "options : command, restrict") {
		t.Fatalf("le signal rouvert dit pourquoi : %+v", o)
	}
	must(t, s.TriageIntrusion(ctx, sigs[0].ID, StatusAccepted, "voulu aussi", t0))
	pass(3)
	if acc, _ := s.AcceptedIntrusions(ctx, WholeFleet, ""); len(acc) != 0 {
		t.Fatalf("disparue : %+v", acc)
	}
	if f := pass(4, changed); len(f) != 1 {
		t.Fatalf("revenue, elle signale : %+v", f)
	}

	// Retirée de la référence à la main : de nouveau à regarder.
	must(t, s.TriageIntrusion(ctx, sigs[0].ID, StatusAccepted, "voulu", t0))
	must(t, s.TriageIntrusion(ctx, sigs[0].ID, StatusOpen, "", t0))
	if o := openSignals(t, s, "srv"); len(o) != 1 || !o[0].Active() {
		t.Fatalf("retirée : %+v", o)
	}
	if f := pass(5, changed); len(f) != 0 || len(openSignals(t, s, "srv")) != 1 {
		t.Fatalf("elle reste ouverte sans nouvelle alerte : %+v", f)
	}
}

// Le même élément sur plusieurs machines se justifie en une fois ; un contenu différent, non.
func TestAcceptEverywhere(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ran := ranOK("cles-ssh")
	a := record(t, s, "a", ran, t0, keyRule())
	record(t, s, "b", ran, t0, keyRule())
	other := keyRule()
	other.Fingerprint = "SHA256:abc sans-restrict"
	record(t, s, "c", ran, t0, other)
	if o := openSignals(t, s, "a"); len(o) != 1 || len(o[0].Same) != 1 || o[0].Same[0] != "b" {
		t.Fatalf("même élément : %+v", o)
	}
	nodes, err := s.TriageIntrusions(ctx, IntrusionTriage{ID: a[0].ID, Status: StatusAccepted, Note: "sauvegarde", Everywhere: true}, t0)
	if err != nil || strings.Join(nodes, ",") != "a,b" {
		t.Fatalf("machines = %v, %v", nodes, err)
	}
	if len(openSignals(t, s, "b")) != 0 || len(openSignals(t, s, "c")) != 1 {
		t.Fatal("b est couverte, c non")
	}
	if f := record(t, s, "d", ran, t0, keyRule()); len(f) != 1 {
		t.Fatal("une machine non couverte signale")
	}
}

// Une règle acceptée avant l'issue 46 n'a pas d'empreinte : elle prend celle du passage suivant.
func TestAcceptedBeforeFingerprint(t *testing.T) {
	s := openTest(t)
	ran := ranOK("cles-ssh")
	sigs := record(t, s, "srv", ran, t0, keyRule())
	must(t, s.TriageIntrusion(context.Background(), sigs[0].ID, StatusAccepted, "voulu", t0))
	if _, err := s.db.ExecContext(context.Background(), `UPDATE intrusion_signals SET accepted_fp=''`); err != nil {
		t.Fatal(err)
	}
	if f := record(t, s, "srv", ran, t0.Add(time.Hour), keyRule()); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
	changed := keyRule()
	changed.Fingerprint = "autre"
	if f := record(t, s, "srv", ran, t0.Add(2*time.Hour), changed); len(f) != 1 {
		t.Fatalf("%+v", f)
	}
}
