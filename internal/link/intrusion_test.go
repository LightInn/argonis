package link

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Un secondaire envoie son contrôle d'intrusion : le principal le range comme le sien et met
// ses alertes en file pour le collecteur. Avant, le secondaire est listé « non contrôlé ».
func TestIntrusionFromSecondary(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	secret, _, err := p.st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := newSecondary(t, p, "srv2")
	if err := c.Join(ctx, secret, "0.20.0"); err != nil {
		t.Fatal(err)
	}
	node := func() store.IntrusionNode {
		t.Helper()
		ns, err := p.st.IntrusionNodes(ctx, store.WholeFleet)
		if err != nil || len(ns) != 1 || ns[0].Node != "srv2" {
			t.Fatalf("machines : %+v %v", ns, err)
		}
		return ns[0]
	}
	if n := node(); n.Uncontrolled == "" || !n.Unverified(time.Now()) || n.LastRun != nil {
		t.Fatalf("un secondaire sans contrôle doit être dit non contrôlé : %+v", n)
	}

	now := time.Now()
	rep := report.Intrusion{
		Version: "0.20.0", StartedAt: now.Add(-time.Minute), FinishedAt: now, Ran: map[string]bool{"comptes": true}, Files: 3, Bytes: 4096,
		Observations: []report.IntrusionObs{
			{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor avec les droits de root (UID 0)"},
			{Check: "comptes", Key: "user:root", Kind: "state", Severity: "haute", Title: "Compte root", Fingerprint: "0:0:/root:/bin/bash", Reason: "root : shell /bin/bash"},
			{Check: "comptes", Key: "group:daemon", Kind: "state", Severity: "moyenne", Title: "Groupe daemon", Fingerprint: "1:", Expected: true, Reason: "groupe système (GID 1), sans membre"},
		},
	}
	if err := c.SendIntrusion(ctx, rep); err != nil {
		t.Fatal(err)
	}
	n := node()
	if n.Uncontrolled != "" || n.LastRun == nil || !n.LastRun.OK || n.Pending != 2 {
		t.Fatalf("passage du secondaire mal rangé : %+v", n)
	}
	q, err := p.st.TakeIntrusionAlerts(ctx)
	if err != nil || len(q) != 1 || q[0].Node != "srv2" || !q[0].First || len(q[0].Signals) != 1 || q[0].Signals[0].Key != "uid0:toor" {
		t.Fatalf("alerte en file : %+v %v", q, err)
	}
	if q, _ := p.st.TakeIntrusionAlerts(ctx); len(q) != 0 {
		t.Fatalf("une alerte prise reste en file : %+v", q)
	}

	// Un contrôle que le principal ne connaît pas est refusé, sans rien ranger.
	bad := rep
	bad.Ran = map[string]bool{"inconnu": true}
	bad.Observations = []report.IntrusionObs{{Check: "inconnu", Key: "x", Kind: "state", Severity: "basse", Title: "x"}}
	if err := c.SendIntrusion(ctx, bad); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("contrôle inconnu accepté : %v", err)
	}
}
