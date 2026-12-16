package intrusion

import (
	"context"
	"testing"
	"time"
)

// fakeClock avance l'heure quand on dort : aucune vraie attente dans les tests.
type fakeClock struct{ t time.Time }

func (f *fakeClock) Now() time.Time { return f.t }
func (f *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.t = f.t.Add(d)
	return nil
}

func newFake() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

func TestThrottleFilesPerSecond(t *testing.T) {
	c := newFake()
	start := c.t
	th := NewThrottle(50, 0, c)
	if err := th.WaitFile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !c.t.Equal(start) {
		t.Fatalf("la première lecture doit être immédiate, %v d'attente", c.t.Sub(start))
	}
	for i := 1; i < 100; i++ {
		if err := th.WaitFile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := c.t.Sub(start); d < 1900*time.Millisecond || d > 2100*time.Millisecond {
		t.Fatalf("100 fichiers à 50/s : %v, attendu environ 2 s", d)
	}
}

func TestThrottleBytesPerSecond(t *testing.T) {
	c := newFake()
	start := c.t
	th := NewThrottle(0, 5<<20, c)
	for i := 0; i < 2; i++ {
		if err := th.WaitBytes(context.Background(), 5<<20); err != nil {
			t.Fatal(err)
		}
	}
	if d := c.t.Sub(start); d < time.Second {
		t.Fatalf("10 Mio à 5 Mio/s : %v, attendu au moins 1 s", d)
	}
}

func TestThrottleNilIsFree(t *testing.T) {
	var th *Throttle
	if err := th.WaitFile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := th.WaitBytes(context.Background(), 1<<30); err != nil {
		t.Fatal(err)
	}
}

func TestThrottleStopsOnCancel(t *testing.T) {
	c := newFake()
	th := NewThrottle(1, 0, c)
	ctx, cancel := context.WithCancel(context.Background())
	_ = th.WaitFile(ctx)
	cancel()
	if err := th.WaitFile(ctx); err == nil {
		t.Fatal("une attente sur un contexte annulé doit échouer")
	}
}
