package store_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func benchDB(b *testing.B) *store.Store {
	b.Helper()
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
	return st
}

// BenchmarkSnapshot mesure le calcul complet des constats (sans cache : ce que paie
// le collecteur à chaque lecture, et le dashboard après une écriture).
func BenchmarkSnapshot(b *testing.B) {
	st := benchDB(b)
	ctx := context.Background()
	if _, err := st.Findings(ctx, store.FindingFilter{Limit: 1}); err != nil { // caches dérivés remplis
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := st.Findings(ctx, store.FindingFilter{Limit: 1}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkActions : le plan d'action (instantané + regroupement par geste).
func BenchmarkActions(b *testing.B) {
	st := benchDB(b)
	ctx := context.Background()
	if _, err := st.Actions(ctx, "", ""); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := st.Actions(ctx, "", ""); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkRecordHistory : la comparaison des constats après chaque analyse.
func BenchmarkRecordHistory(b *testing.B) {
	st := benchDB(b)
	ctx := context.Background()
	if err := st.RecordHistory(ctx); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if err := st.RecordHistory(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSnapshotRetained : mémoire retenue par un instantané (après ramasse-miettes).
func BenchmarkSnapshotRetained(b *testing.B) {
	st := benchDB(b)
	ctx := context.Background()
	st.EnableReadCache(time.Hour, 4)
	var m0, m1 runtime.MemStats
	runtime.GC() //nolint:revive // mesure de la mémoire retenue : partir d'un tas propre
	runtime.ReadMemStats(&m0)
	fs, err := st.Findings(ctx, store.FindingFilter{Limit: 1 << 30, All: true})
	if err != nil {
		b.Fatal(err)
	}
	runtime.GC() //nolint:revive // idem, après le calcul
	runtime.ReadMemStats(&m1)
	for b.Loop() {
	}
	b.ReportMetric(float64(m1.HeapAlloc-m0.HeapAlloc)/(1<<20), "Mo-retenus")
	b.ReportMetric(float64(len(fs)), "constats")
	b.ReportMetric(float64(m1.HeapAlloc-m0.HeapAlloc)/float64(len(fs)), "octets/constat")
	runtime.KeepAlive(fs)
}
