package storetest

import (
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// Open ouvre une base vide dans un dossier temporaire du test et la ferme à la fin.
func Open(tb testing.TB) *store.Store {
	tb.Helper()
	return OpenAt(tb, filepath.Join(tb.TempDir(), "a.db"))
}

// OpenAt ouvre la base du chemin donné et la ferme à la fin du test.
func OpenAt(tb testing.TB, path string) *store.Store {
	tb.Helper()
	st, err := store.Open(tb.Context(), path)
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
