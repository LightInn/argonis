package storetest

import (
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// Open ouvre une base vide dans un dossier temporaire du test et la ferme à la fin.
func Open(tb testing.TB) *store.Store {
	tb.Helper()
	st, err := store.Open(tb.Context(), filepath.Join(tb.TempDir(), "a.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := st.Close(); err != nil {
			tb.Error(err)
		}
	})
	return st
}
