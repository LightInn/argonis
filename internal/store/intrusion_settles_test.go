package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Un compte de service à shell qu'on ferme (mot de passe verrouillé, clé retirée) : la règle
// cesse, et son signal ouvert se clôt seul avec la raison de l'état qui la règle, gardée comme
// note dans son historique. Si une porte se rouvre, le signal renaît, sans cette note.
func TestRuleSettledByStateClosesWithReason(t *testing.T) {
	s := openTest(t)
	reach := ruleObs("comptes", "shell:postgres")
	reach.Detail = "Shell : /bin/bash ; joignable par : mot de passe défini"
	user := stObs("comptes", "user:postgres", "110:110:/var/lib/postgresql:/bin/bash")
	record(t, s, "n1", ranOK("comptes"), t0, reach, user)
	validateAll(t, s, "n1", t0)
	if l := openSignals(t, s, "n1"); len(l) != 1 || l[0].Key != "shell:postgres" {
		t.Fatalf("ouverts = %+v", l)
	}

	const why = "compte du paquet postgresql (shell /bin/bash) : mot de passe verrouillé, aucune clé SSH"
	settled := user
	settled.Expected, settled.Inert, settled.Reason, settled.Settles = true, true, why, "shell:postgres"
	record(t, s, "n1", ranOK("comptes"), t0.Add(time.Hour), settled)
	if l := openSignals(t, s, "n1"); len(l) != 0 {
		t.Fatalf("la règle ne vaut plus : %+v", l)
	}
	all, err := s.IntrusionSignals(context.Background(), WholeFleet, "n1", true)
	if err != nil || len(all) != 1 || !all[0].Closed || all[0].StatusNote != "clos seul : "+why {
		t.Fatalf("clos = %+v, %v", all, err)
	}

	// Une autre règle du contrôle qui cesse sans état pour la régler se clôt sans note.
	record(t, s, "n1", ranOK("comptes"), t0.Add(2*time.Hour), settled, ruleObs("comptes", "uid0:toor"))
	record(t, s, "n1", ranOK("comptes"), t0.Add(3*time.Hour), settled)
	all, _ = s.IntrusionSignals(context.Background(), WholeFleet, "n1", true)
	for _, g := range all {
		if g.Key == "uid0:toor" && (!g.Closed || g.StatusNote != "") {
			t.Fatalf("uid0:toor = %+v", g)
		}
	}

	// Un mot de passe reposé : le signal renaît, et dit lequel.
	record(t, s, "n1", ranOK("comptes"), t0.Add(4*time.Hour), reach, user)
	l := openSignals(t, s, "n1")
	if len(l) != 1 || l[0].Key != "shell:postgres" || l[0].StatusNote != "" || l[0].Detail != reach.Detail {
		t.Fatalf("renaît = %+v", l)
	}
}

// Une règle acceptée avec sa justification, puis réglée : la note de clôture s'ajoute à la
// justification, qui reste.
func TestRuleSettledKeepsDecisionNote(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	user := stObs("comptes", "user:postgres", "110:110:/var/lib/postgresql:/bin/bash")
	record(t, s, "n1", ranOK("comptes"), t0, ruleObs("comptes", "shell:postgres"), user)
	l := openSignals(t, s, "n1")
	if len(l) != 1 {
		t.Fatalf("ouverts = %+v", l)
	}
	if err := s.TriageIntrusion(ctx, l[0].ID, "accepted", "compte de sauvegarde, voulu", t0); err != nil {
		t.Fatal(err)
	}
	user.Expected, user.Reason, user.Settles = true, "mot de passe verrouillé, aucune clé SSH", "shell:postgres"
	record(t, s, "n1", ranOK("comptes"), t0.Add(time.Hour), user)
	all, err := s.IntrusionSignals(ctx, WholeFleet, "n1", true)
	if err != nil || len(all) != 1 || !all[0].Closed || all[0].Status != "accepted" ||
		all[0].StatusNote != "compte de sauvegarde, voulu · clos seul : mot de passe verrouillé, aucune clé SSH" {
		t.Fatalf("clos = %+v, %v", all, err)
	}
}

// D'un secondaire, settles arrive par le rapport (JSON) : sa règle se clôt de même.
func TestRuleSettledFromSecondary(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	pass := func(at time.Time, obs ...report.IntrusionObs) {
		t.Helper()
		b, err := json.Marshal(report.Intrusion{StartedAt: at, FinishedAt: at, Ran: map[string]bool{"comptes": true}, Observations: obs})
		if err != nil {
			t.Fatal(err)
		}
		var rep report.Intrusion
		if err := json.Unmarshal(b, &rep); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.RecordIntrusionPass(ctx, "srv1", rep, at); err != nil {
			t.Fatal(err)
		}
	}
	user := report.IntrusionObs{Check: "comptes", Key: "user:postgres", Kind: "state", Severity: "haute", Title: "Compte postgres", Fingerprint: "110"}
	pass(t0, report.IntrusionObs{Check: "comptes", Key: "shell:postgres", Kind: "rule", Severity: "moyenne", Title: "shell"}, user)
	user.Expected, user.Reason, user.Settles = true, "mot de passe verrouillé, aucune clé SSH", "shell:postgres"
	pass(t0.Add(time.Hour), user)
	all, err := s.IntrusionSignals(ctx, WholeFleet, "srv1", true)
	if err != nil || len(all) != 1 || !all[0].Closed || all[0].StatusNote != "clos seul : mot de passe verrouillé, aucune clé SSH" {
		t.Fatalf("clos = %+v, %v", all, err)
	}
}
