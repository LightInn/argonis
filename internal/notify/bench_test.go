package notify_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// BenchmarkAfterScan : ce que le collecteur enchaîne après chaque analyse (alertes, veille des
// correctifs, historique) sur un parc de 30 000 constats, avec ou sans instantané partagé.
func BenchmarkAfterScan(b *testing.B) {
	path := os.Getenv("ARGONIS_BENCH_DB")
	if path == "" {
		path = filepath.Join(b.TempDir(), "bench.db")
	}
	_, statErr := os.Stat(path)
	st, err := store.Open(context.Background(), path)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	if statErr != nil {
		if err := storetest.Seed(context.Background(), st, storetest.Realistic, 1); err != nil {
			b.Fatal(err)
		}
	}
	n := &notify.Notifier{Store: st, Min: store.PriorityUrgent, Patch: true}
	for _, shared := range []bool{false, true} {
		name := "instantané-par-lecteur"
		if shared {
			name = "instantané-partagé"
		}
		b.Run(name, func(b *testing.B) {
			ctx := context.Background()
			if shared {
				ctx = st.PinSnapshot(ctx)
			}
			// premier passage : amorçage silencieux des états
			_ = n.Run(ctx)
			_ = notify.WatchPatches(ctx, st, n, true, time.Now())
			_ = st.RecordHistory(ctx)
			builds := st.SnapshotBuilds()
			for b.Loop() {
				pass := ctx
				if shared {
					pass = st.PinSnapshot(context.Background())
				}
				_ = n.Run(pass)
				_ = notify.WatchPatches(pass, st, n, true, time.Now())
				if err := st.RecordHistory(pass); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(st.SnapshotBuilds()-builds)/float64(b.N), "instantanés/op")
		})
	}
}
