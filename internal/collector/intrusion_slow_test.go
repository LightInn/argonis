package collector

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/store"
)

func waitIntrusionIdle(t *testing.T, c *Collector) {
	t.Helper()
	for i := 0; i < 500 && c.intrusionBusy.Load(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if c.intrusionBusy.Load() {
		t.Fatal("le passage ne se termine pas")
	}
}

// Pendant une analyse, aucun passage ne part (le passage refait après une mise à jour partait
// avec l'analyse complète, et journalctl n'avait plus de CPU) ; la demande attend la fin.
func TestIntrusionNeverStartsDuringScan(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.a", Reader: intrusion.NewMemReader(healthyFS())})
	c, st, _ := newIntrusionCollector(t, src)
	ctx := context.Background()
	_ = st.SetMeta(ctx, store.MetaIntrusionRequest, "1")

	c.scanning.Store(true)
	c.startIntrusion(ctx)
	if c.intrusionBusy.Load() || src.calls.Load() != 0 {
		t.Fatal("aucun passage pendant une analyse")
	}
	if v, _ := st.Meta(ctx, store.MetaIntrusionRequest); v != "1" {
		t.Fatalf("la demande doit attendre la fin de l'analyse : %q", v)
	}
	c.scanning.Store(false)
	c.startIntrusion(ctx)
	waitIntrusionIdle(t, c)
	if src.calls.Load() != 1 {
		t.Fatalf("%d passages après l'analyse, attendu 1", src.calls.Load())
	}
}

// Un contrôle arrêté faute de temps (ErrSlow) fait refaire le passage bientôt, pas le
// lendemain, au plus intrusionRetryMax fois d'affilée ; un passage qui aboutit remet le compte
// à zéro.
func TestIntrusionSlowCheckRetriedSoon(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.a", Reader: intrusion.NewMemReader(healthyFS())})
	c, _, _ := newIntrusionCollector(t, src)
	ctx := context.Background()
	slow := true
	c.IntrusionChecks = []intrusion.Check{{ID: "lent", Run: func(context.Context, *intrusion.Env) ([]intrusion.Observation, error) {
		if slow {
			return nil, fmt.Errorf("lecture trop longue : %w : %w", intrusion.ErrSlow, intrusion.ErrUnreadable)
		}
		return nil, nil
	}}}

	c.startIntrusion(ctx) // jamais lancé : dû
	waitIntrusionIdle(t, c)
	for i := 1; i <= intrusionRetryMax; i++ {
		at := c.intrusionRetryAt.Load()
		if at == 0 {
			t.Fatalf("essai %d : aucun nouvel essai prévu", i)
		}
		if d := time.Until(time.Unix(0, at)); d < intrusionRetryEvery-time.Minute || d > intrusionRetryEvery {
			t.Fatalf("essai %d dans %s, attendu %s", i, d, intrusionRetryEvery)
		}
		c.startIntrusion(ctx) // pas encore l'heure
		if c.intrusionBusy.Load() {
			t.Fatalf("essai %d lancé avant l'heure", i)
		}
		c.intrusionRetryAt.Store(time.Now().Add(-time.Second).UnixNano())
		c.startIntrusion(ctx)
		waitIntrusionIdle(t, c)
		if n := src.calls.Load(); n != int32(i+1) {
			t.Fatalf("essai %d : %d passages", i, n)
		}
	}
	if c.intrusionRetryAt.Load() != 0 {
		t.Fatal("au-delà de intrusionRetryMax essais, plus de nouvel essai : le passage suivant")
	}

	// Le passage suivant a de nouveau ses essais, et un passage qui aboutit n'en prévoit pas.
	c.planRetry(true)
	if c.intrusionRetryAt.Load() == 0 {
		t.Fatal("le compte d'essais doit repartir à zéro")
	}
	slow = false
	c.intrusionRetryAt.Store(time.Now().Add(-time.Second).UnixNano())
	c.startIntrusion(ctx)
	waitIntrusionIdle(t, c)
	if c.intrusionRetryAt.Load() != 0 || c.intrusionRetries.Load() != 0 {
		t.Fatal("un passage qui aboutit ne prévoit pas de nouvel essai")
	}
}

// La lecture du journal attend que l'analyse en cours rende la main, et s'arrête avec le
// service.
func TestScanQuietWaitsForScan(t *testing.T) {
	old := scanQuietStep
	scanQuietStep = 5 * time.Millisecond
	t.Cleanup(func() { scanQuietStep = old })
	c := &Collector{}
	c.scanning.Store(true)
	go func() {
		time.Sleep(50 * time.Millisecond)
		c.scanning.Store(false)
	}()
	start := time.Now()
	if err := c.scanQuiet(context.Background()); err != nil || c.scanning.Load() || time.Since(start) < 40*time.Millisecond {
		t.Fatalf("attente : %v après %s", err, time.Since(start))
	}
	c.scanning.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.scanQuiet(ctx); err == nil {
		t.Fatal("l'arrêt du service interrompt l'attente")
	}
}
