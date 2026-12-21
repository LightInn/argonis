package collector

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Les signaux d'un passage reçu d'un secondaire partent en alerte du collecteur, une fois.
func TestRemoteIntrusionAlerts(t *testing.T) {
	ctx := context.Background()
	c, st, got := newIntrusionCollector(t, &fakeIntrusionSource{})
	now := time.Now()
	rep := report.Intrusion{
		StartedAt: now, FinishedAt: now, Ran: map[string]bool{"comptes": true},
		Observations: []report.IntrusionObs{{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor avec les droits de root (UID 0)"}},
	}
	fresh, _, err := st.RecordIntrusionPass(ctx, "srv2", rep, now)
	if err != nil || len(fresh) != 1 {
		t.Fatalf("%v %+v", err, fresh)
	}
	if err := st.QueueIntrusionAlert(ctx, "srv2", false, fresh); err != nil {
		t.Fatal(err)
	}
	c.remoteIntrusionAlerts(ctx)
	c.remoteIntrusionAlerts(ctx)
	all := got.all()
	if len(all) != 1 || !strings.Contains(all[0], "srv2") || !strings.Contains(all[0], "toor") {
		t.Fatalf("alertes : %q", all)
	}
}
