package store_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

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
	st, err := store.Open(path)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { st.Close() })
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
