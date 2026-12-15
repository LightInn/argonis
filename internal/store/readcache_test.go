package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestReadCache(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.EnableReadCache(time.Minute, 4)
	calls := 0
	fn := func() (int, error) { calls++; return calls, nil }
	for i := 0; i < 3; i++ {
		if v, _ := cached(st, "k", fn); v != 1 {
			t.Fatalf("valeur %d : le résultat doit venir du cache", v)
		}
	}
	// Une écriture du dashboard invalide.
	st.InvalidateReadCache()
	if v, _ := cached(st, "k", fn); v != 2 {
		t.Fatalf("après écriture : %d, attendu un nouveau calcul", v)
	}
	// Une erreur n'est pas gardée.
	fail := func() (int, error) { calls++; return 0, context.Canceled }
	if _, err := cached(st, "e", fail); err == nil {
		t.Fatal("erreur attendue")
	}
	if v, err := cached(st, "e", fn); err != nil || v != 4 {
		t.Fatalf("après erreur : %d %v", v, err)
	}
}
