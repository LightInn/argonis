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
		Version: "0.20.0", StartedAt: now.Add(-time.Minute), FinishedAt: now, Ran: map[string]bool{"comptes": true, "ports": false}, Files: 3, Bytes: 4096,
		Observations: []report.IntrusionObs{
			// Le programme qui écoute un port (champ ajouté) arrive avec lui, borné comme les autres textes.
			{
				Check: "ports", Key: "tcp:0.0.0.0:8080", Kind: "state", Severity: "haute", Title: "Port tcp en écoute : 0.0.0.0:8080", Fingerprint: "tcp:0.0.0.0:8080",
				Program: "java, unité app.service, exécutable hors paquet : /opt/app/bin/java" + strings.Repeat("x", 5000),
			},
			{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor avec les droits de root (UID 0)"},
			{Check: "comptes", Key: "user:root", Kind: "state", Severity: "haute", Title: "Compte root", Fingerprint: "0:0:/root:/bin/bash", Reason: "root : shell /bin/bash"},
			{Check: "comptes", Key: "group:daemon", Kind: "state", Severity: "moyenne", Title: "Groupe daemon", Fingerprint: "1:", Expected: true, Reason: "groupe système (GID 1), sans membre"},
		},
	}
	if err := c.SendIntrusion(ctx, rep); err != nil {
		t.Fatal(err)
	}
	n := node()
	if n.Uncontrolled != "" || n.LastRun == nil || !n.LastRun.OK || n.Pending != 3 {
		t.Fatalf("passage du secondaire mal rangé : %+v", n)
	}
	pend, err := p.st.PendingBaseline(ctx, "srv2")
	if err != nil {
		t.Fatal(err)
	}
	var program string
	for _, e := range pend {
		if e.Key == "tcp:0.0.0.0:8080" {
			program = e.Program
		}
	}
	if !strings.HasPrefix(program, "java, unité app.service") || len(program) > maxIntrusionText+len("…") {
		t.Fatalf("programme du secondaire : %d octets, %.40q", len(program), program)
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

// Relecture de 0b2f4e6 : un passage daté de 2099 (horloge en avance, ou secondaire compromis
// qui se tait ensuite) ne garde pas la machine « vérifiée » : il est daté à sa réception, et
// la machine redevient non vérifiée 36 h après, comme pour un passage du principal.
func TestIntrusionDatedOnReceipt(t *testing.T) {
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
	future := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	rep := report.Intrusion{Version: "0.20.0", StartedAt: future.Add(-3 * time.Hour), FinishedAt: future, Ran: map[string]bool{"comptes": true}}
	before := time.Now()
	if err := c.SendIntrusion(ctx, rep); err != nil {
		t.Fatal(err)
	}
	ns, err := p.st.IntrusionNodes(ctx, store.WholeFleet)
	if err != nil || len(ns) != 1 || ns[0].LastRun == nil {
		t.Fatalf("%+v %v", ns, err)
	}
	r := ns[0].LastRun
	if r.FinishedAt.Before(before.Add(-time.Second)) || r.FinishedAt.After(time.Now().Add(time.Second)) {
		t.Fatalf("passage daté par le secondaire : %v", r.FinishedAt)
	}
	if took := r.FinishedAt.Sub(r.StartedAt); took != maxIntrusionTook {
		t.Fatalf("durée annoncée de 3 h bornée à %v : %v", maxIntrusionTook, took)
	}
	if !ns[0].Verified(time.Now()) || ns[0].Verified(time.Now().Add(store.StaleAfter+time.Hour)) {
		t.Fatal("vérifiée à la réception, non vérifiée 36 h après")
	}
}

func TestRestampIntrusion(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name          string
		start, finish time.Time
		took          time.Duration
	}{
		{"durée ordinaire", now.Add(-48 * time.Hour), now.Add(-48*time.Hour + 4*time.Minute), 4 * time.Minute},
		{"fin avant le début", now, now.Add(-time.Hour), 0},
		{"dates absentes", time.Time{}, time.Time{}, 0},
	} {
		rep := report.Intrusion{StartedAt: c.start, FinishedAt: c.finish}
		restampIntrusion(&rep, now)
		if !rep.FinishedAt.Equal(now) || rep.FinishedAt.Sub(rep.StartedAt) != c.took {
			t.Errorf("%s : %v → %v", c.name, rep.StartedAt, rep.FinishedAt)
		}
	}
}
