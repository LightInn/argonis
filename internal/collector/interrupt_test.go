package collector

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// stopIntel : l'arrêt du collecteur tombe pendant la lecture du catalogue KEV.
type stopIntel struct{ stop context.CancelFunc }

func (s stopIntel) KEVCatalog(ctx context.Context) ([]intel.KEV, error) {
	s.stop()
	return nil, ctx.Err()
}

func (stopIntel) Scores(ctx context.Context, _ []string) ([]intel.EPSS, error) {
	return nil, ctx.Err()
}

// interruptedScan : une analyse complète coupée pendant la lecture du catalogue KEV ; rend
// la base et l'analyse inscrite.
func interruptedScan(t *testing.T, noResume bool) (*store.Store, store.Scan) {
	t.Helper()
	st := storetest.Open(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	c := &Collector{
		Store: st, OSV: &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}, Node: "srv",
		Version: "v1", Interval: time.Hour, Intel: stopIntel{stop}, KEV: true, EPSS: true, NoResume: noResume,
	}
	c.Inventorier = Inventorier{
		HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}}, nil
		},
	}
	_ = c.Run(ctx, KindFull)
	scans, err := st.Scans(context.Background(), store.WholeFleet, 1)
	if err != nil || len(scans) != 1 {
		t.Fatalf("analyses : %v %v", scans, err)
	}
	return st, scans[0]
}

// Un arrêt pendant une analyse ne l'inscrit ni réussie ni en échec de ses sources : elle est
// dite interrompue, sans les « context canceled » de chaque source, et redemandée pour le
// redémarrage. Avant, elle était inscrite « ok » avec « catalogue KEV : context canceled ;
// NVD : context canceled ; … », affiché au premier écran jusqu'à l'analyse suivante.
func TestStopDuringScanIsInterrupted(t *testing.T) {
	st, sc := interruptedScan(t, false)
	if sc.Status != store.ScanInterrupted || sc.Message != store.ScanResumesMessage {
		t.Fatalf("analyse coupée : %q, %q", sc.Status, sc.Message)
	}
	ctx := context.Background()
	if last, _ := st.LastSuccess(ctx, KindFull); !last.IsZero() {
		t.Fatal("une analyse interrompue ne compte pas comme réussie")
	}
	if kind, _ := st.TakeScanRequests(ctx); kind != KindFull {
		t.Fatalf("l'analyse interrompue doit être redemandée pour le redémarrage, got %q", kind)
	}
}

// argonis scan coupé par Ctrl-C : interrompue aussi, mais pas relancée derrière l'utilisateur.
func TestStoppedCommandScanIsNotResumed(t *testing.T) {
	st, sc := interruptedScan(t, true)
	if sc.Status != store.ScanInterrupted || sc.Message != store.ScanStoppedMessage {
		t.Fatalf("analyse coupée : %q, %q", sc.Status, sc.Message)
	}
	if kind, _ := st.TakeScanRequests(context.Background()); kind != "" {
		t.Fatalf("Ctrl-C ne redemande rien, got %q", kind)
	}
}

// Un arrêt brutal (rien n'a clos l'analyse : SIGKILL, mémoire épuisée) : au redémarrage, elle
// est close en échec, avec la raison et où regarder, et redemandée. Un échec et non une
// interruption : tuée à chaque fois, elle doit lever l'alerte, pas « reprendre » pour toujours.
// Coupée net une deuxième fois de suite, elle n'est plus redemandée et l'analyse planifiée
// attend un intervalle : pas de boucle silencieuse de redémarrages.
func TestRestartClosesKilledScanAsFailed(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	c := &Collector{Store: st, Node: "srv", Version: "v1"}
	kill := func() (int, store.Scan) {
		t.Helper()
		if _, err := st.StartScan(ctx, KindFull); err != nil {
			t.Fatal(err)
		}
		killed, err := c.restart(ctx)
		if err != nil {
			t.Fatal(err)
		}
		scans, _ := st.Scans(ctx, store.WholeFleet, 1)
		sc := scans[0]
		if sc.Status != stateError || sc.FinishedAt.IsZero() || !store.IsKilledScan(sc.Message) ||
			!strings.Contains(sc.Message, "journalctl -u argonis-collector") {
			t.Fatalf("analyse tuée : %+v", sc)
		}
		return killed, sc
	}
	if killed, _ := c.restart(ctx); killed != 0 {
		t.Fatalf("rien en cours : %d", killed)
	}
	if killed, _ := kill(); killed != 1 {
		t.Fatalf("première : %d", killed)
	}
	if kind, _ := st.TakeScanRequests(ctx); kind != KindFull {
		t.Fatalf("la première analyse tuée doit être redemandée, got %q", kind)
	}
	killed, sc := kill()
	if killed != 2 || !strings.Contains(sc.Message, "2 fois de suite") {
		t.Fatalf("deuxième de suite : %d, %q", killed, sc.Message)
	}
	if kind, _ := st.TakeScanRequests(ctx); kind != "" {
		t.Fatalf("deuxième de suite : plus de reprise immédiate, got %q", kind)
	}
	now := time.Now()
	if !resumeHold(1, now, time.Hour).IsZero() || !resumeHold(2, now, time.Hour).Equal(now.Add(time.Hour)) {
		t.Fatal("la reprise planifiée attend un intervalle à partir de la deuxième de suite")
	}

	// Une analyse qui se termine rompt la série.
	id, _ := st.StartScan(ctx, KindMatch)
	if err := st.FinishScan(ctx, id, "ok", ""); err != nil {
		t.Fatal(err)
	}
	if killed, _ := kill(); killed != 1 {
		t.Fatalf("après une analyse finie, la série repart : %d", killed)
	}
}
