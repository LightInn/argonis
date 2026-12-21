package secondary

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Le secondaire contrôle sa machine et envoie le passage : le principal la liste avec sa
// référence à relire, au lieu de l'ignorer. Le passage suivant attend son heure, même après un
// redémarrage du service.
func TestSecondarySendsIntrusion(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hosts atomic.Int32
	a := newAgent(t, p, 0, &hosts, npm)
	var passes atomic.Int32
	last := filepath.Join(t.TempDir(), "intrusion-last")
	plan := func() *IntrusionPlan {
		return &IntrusionPlan{Every: 24 * time.Hour, Hour: 3, LastPath: last, Pass: func(ctx context.Context) report.Intrusion {
			passes.Add(1)
			rep, _ := collector.IntrusionPass(ctx, intrusiontest.Profiles()[0].Build(), intrusion.Stage1(), intrusion.FileCache{}, time.Minute, -1, -1, nil)
			return rep
		}}
	}
	a.Intrusion = plan()
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	ns, err := p.st.IntrusionNodes(ctx, store.WholeFleet)
	if err != nil || len(ns) != 1 || ns[0].LastRun == nil || !ns[0].LastRun.OK || ns[0].Pending == 0 || ns[0].Uncontrolled != "" {
		t.Fatalf("passage du secondaire absent du principal : %+v %v", ns, err)
	}
	if _, err := os.Stat(last); err != nil {
		t.Fatalf("heure du passage non gardée : %v", err)
	}
	a.Intrusion = plan() // redémarrage du service
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	if n := passes.Load(); n != 1 {
		t.Fatalf("%d passages : le suivant attend son heure", n)
	}
}

func waitIdle(t *testing.T, p *IntrusionPlan) {
	t.Helper()
	for range 500 {
		if !p.busy.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("passage jamais terminé")
}
