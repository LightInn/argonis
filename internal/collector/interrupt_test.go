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

// Un arrêt pendant une analyse ne l'inscrit ni réussie ni en échec de ses sources : elle est
// dite interrompue, sans les « context canceled » de chaque source, et redemandée pour le
// redémarrage. Avant, elle était inscrite « ok » avec « catalogue KEV : context canceled ;
// NVD : context canceled ; … », affiché au premier écran jusqu'à l'analyse suivante.
func TestStopDuringScanIsInterrupted(t *testing.T) {
	st := storetest.Open(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	c := &Collector{
		Store: st, OSV: &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}, Node: "srv",
		Version: "v1", Interval: time.Hour, Intel: stopIntel{stop}, KEV: true, EPSS: true,
	}
	c.Inventorier = Inventorier{
		HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}}, nil
		},
	}
	_ = c.Run(ctx, KindFull)

	bg := context.Background()
	scans, err := st.Scans(bg, store.WholeFleet, 1)
	if err != nil || len(scans) != 1 {
		t.Fatalf("analyses : %v %v", scans, err)
	}
	sc := scans[0]
	if sc.Status != store.ScanInterrupted {
		t.Fatalf("statut %q (%q), %q attendu", sc.Status, sc.Message, store.ScanInterrupted)
	}
	if strings.Contains(sc.Message, "context canceled") || !strings.Contains(sc.Message, "interrompue") {
		t.Fatalf("message %q : une phrase courte, sans erreur de source", sc.Message)
	}
	if last, _ := st.LastSuccess(bg, KindFull); !last.IsZero() {
		t.Fatal("une analyse interrompue ne compte pas comme réussie")
	}
	if kind, _ := st.TakeScanRequests(bg); kind != KindFull {
		t.Fatalf("l'analyse interrompue doit être redemandée pour le redémarrage, got %q", kind)
	}
}

// Un arrêt brutal (rien n'a clos l'analyse) : au redémarrage, elle est dite interrompue et
// redemandée elle aussi.
func TestRestartClosesAndResumesKilledScan(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if _, err := st.StartScan(ctx, KindMatch); err != nil {
		t.Fatal(err)
	}
	c := &Collector{Store: st, Node: "srv", Version: "v1"}
	if err := c.restart(ctx); err != nil {
		t.Fatal(err)
	}
	scans, _ := st.Scans(ctx, store.WholeFleet, 1)
	if len(scans) != 1 || scans[0].Status != store.ScanInterrupted || scans[0].FinishedAt.IsZero() {
		t.Fatalf("analyse coupée : %+v", scans)
	}
	if kind, _ := st.TakeScanRequests(ctx); kind != KindMatch {
		t.Fatalf("l'analyse coupée doit être redemandée, got %q", kind)
	}
}
