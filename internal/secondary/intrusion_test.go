package secondary

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/link"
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

// Un passage interrompu (service redémarré pendant le passage) ou non envoyé (principal
// injoignable) n'est pas compté comme fait : il est retenté au démarrage suivant, ou une heure
// plus tard, et non le lendemain à l'heure creuse.
func TestSecondaryIntrusionRetried(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hosts atomic.Int32
	a := newAgent(t, p, 0, &hosts, npm)
	key, err := link.LoadOrCreateKey(filepath.Join(t.TempDir(), "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	a.Client = link.NewClient("https://127.0.0.1:1", "épinglé", "vps2", key) // principal injoignable
	last := filepath.Join(t.TempDir(), "intrusion-last")
	var passes atomic.Int32
	var writtenBefore atomic.Bool
	plan := func() *IntrusionPlan {
		return &IntrusionPlan{Every: 24 * time.Hour, Hour: 3, LastPath: last, Pass: func(context.Context) report.Intrusion {
			passes.Add(1)
			if _, err := os.Stat(last); err == nil {
				writtenBefore.Store(true) // un redémarrage maintenant perdrait le passage
			}
			return report.Intrusion{Ran: map[string]bool{"comptes": true}}
		}}
	}
	a.Intrusion = plan()
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	if writtenBefore.Load() {
		t.Fatal("heure du passage écrite avant le passage : un redémarrage pendant le passage le perd")
	}
	if _, err := os.Stat(last); err == nil {
		t.Fatal("passage non envoyé compté comme fait : il attendrait le lendemain")
	}
	a.intrusionTick(ctx) // tour suivant de la boucle : pas de nouvel essai tout de suite
	waitIdle(t, a.Intrusion)
	if n := passes.Load(); n != 1 {
		t.Fatalf("%d passages : un principal injoignable ne se martèle pas", n)
	}
	a.Intrusion.retryAt = time.Now().Add(-time.Second) // une heure plus tard
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	if n := passes.Load(); n != 2 {
		t.Fatalf("%d passages : l'envoi raté est retenté une heure plus tard", n)
	}
	if wait := time.Until(a.Intrusion.retryAt); wait < 110*time.Minute || wait > 2*time.Hour {
		t.Fatalf("deuxième échec : prochain essai dans %v, 2 h attendues (les essais s'espacent)", wait)
	}
	a.Client = p.client // principal revenu ; service redémarré
	a.Intrusion = plan()
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	if _, err := os.Stat(last); passes.Load() != 3 || err != nil {
		t.Fatalf("au démarrage, le passage dû est retenté et gardé une fois envoyé : %d passages, %v", passes.Load(), err)
	}
}

// Un passage qui panique n'est pas relancé à chaque tour de la boucle (toutes les minutes) :
// il attend son prochain essai, comme un envoi raté.
func TestSecondaryIntrusionPanicNotHammered(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hosts atomic.Int32
	a := newAgent(t, p, 0, &hosts, npm)
	var passes atomic.Int32
	a.Intrusion = &IntrusionPlan{Every: 24 * time.Hour, Hour: 3, Pass: func(context.Context) report.Intrusion {
		passes.Add(1)
		panic("contrôle cassé")
	}}
	for range 3 {
		a.intrusionTick(ctx)
		waitIdle(t, a.Intrusion)
	}
	if n := passes.Load(); n != 1 {
		t.Fatalf("%d passages en trois tours : une panique relance le contrôle à chaque tour", n)
	}
	if a.Intrusion.fails != 1 || time.Until(a.Intrusion.retryAt) < 50*time.Minute {
		t.Fatalf("après la panique : %d échecs, prochain essai %v", a.Intrusion.fails, a.Intrusion.retryAt)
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

// Après une mise à jour d'Argonis, le secondaire refait son passage au démarrage, sans
// attendre l'heure creuse du lendemain ; une fois par démarrage. Le fichier d'avant (l'heure
// seule) se lit encore, comme un passage d'une version inconnue.
func TestSecondaryIntrusionRedoneAfterUpdate(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hosts atomic.Int32
	a := newAgent(t, p, 0, &hosts, npm)
	last := filepath.Join(t.TempDir(), "intrusion-last")
	var passes atomic.Int32
	plan := func() *IntrusionPlan {
		return &IntrusionPlan{Every: 24 * time.Hour, Hour: 3, LastPath: last, Pass: func(context.Context) report.Intrusion {
			passes.Add(1)
			return report.Intrusion{Ran: map[string]bool{"comptes": true}}
		}}
	}
	recent := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if err := os.WriteFile(last, []byte(recent+"\n"), 0o600); err != nil { // format d'avant
		t.Fatal(err)
	}
	a.Version = "v0.20.1"
	a.Intrusion = plan()
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	if n := passes.Load(); n != 1 {
		t.Fatalf("%d passages après la mise à jour, 1 attendu", n)
	}
	a.Intrusion.retryAt = time.Time{}
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	a.Intrusion = plan() // redémarrage, même version : on attend l'heure creuse
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	if n := passes.Load(); n != 1 {
		t.Fatalf("%d passages : même version, rien n'est dû", n)
	}
	b, _ := os.ReadFile(last)
	if f := strings.Fields(string(b)); len(f) != 2 || f[1] != "v0.20.1" {
		t.Fatalf("fichier du dernier passage : %q", b)
	}
}

// Un contrôle arrêté faute de temps (machine chargée) : le passage, envoyé, est refait dans
// IntrusionSoon, au plus IntrusionSoonMax fois d'affilée, et non le lendemain.
func TestSecondaryIntrusionSlowRetriedSoon(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hosts atomic.Int32
	a := newAgent(t, p, 0, &hosts, npm)
	var passes atomic.Int32
	var slow atomic.Bool
	slow.Store(true)
	a.Intrusion = &IntrusionPlan{Every: 24 * time.Hour, Hour: 3, LastPath: filepath.Join(t.TempDir(), "intrusion-last"), Pass: func(context.Context) report.Intrusion {
		passes.Add(1)
		return report.Intrusion{Ran: map[string]bool{"comptes": true}, Retry: slow.Load()}
	}}
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	for i := 1; i <= IntrusionSoonMax; i++ {
		if d := time.Until(a.Intrusion.soonAt); d < IntrusionSoon-time.Minute || d > IntrusionSoon {
			t.Fatalf("essai %d dans %s, attendu %s", i, d, IntrusionSoon)
		}
		a.intrusionTick(ctx) // pas encore l'heure
		waitIdle(t, a.Intrusion)
		if n := passes.Load(); n != int32(i) {
			t.Fatalf("essai %d lancé avant l'heure", i)
		}
		a.Intrusion.soonAt, a.Intrusion.retryAt = time.Now().Add(-time.Second), time.Now().Add(-time.Second)
		a.intrusionTick(ctx)
		waitIdle(t, a.Intrusion)
		if n := passes.Load(); n != int32(i+1) {
			t.Fatalf("essai %d : %d passages", i, n)
		}
	}
	if !a.Intrusion.soonAt.IsZero() {
		t.Fatal("au-delà de IntrusionSoonMax essais : le passage du lendemain")
	}
	a.Intrusion.retryAt = time.Time{}
	a.intrusionTick(ctx)
	waitIdle(t, a.Intrusion)
	if n := passes.Load(); n != IntrusionSoonMax+1 {
		t.Fatalf("%d passages : le suivant attend son heure", n)
	}
}
