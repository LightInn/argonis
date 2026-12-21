package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Budgets des pages de la flotte sur le parc du travail (storetest.Work : 20 machines, 5
// clusters k3s, 600 cibles) : ce que coûte Projets quand il y a beaucoup de machines et de
// cibles plutôt que beaucoup de constats. Mesures en commentaire, marge d'environ 50 %.
var workBudgets = []struct {
	path   string
	budget uint64
}{
	{"/projets", 6 << 20}, // 11 Mo et 450 Ko de page → 4,3 Mo et 54 Ko (groupes repliés)
	{"/projets/groupe?g=Machines&k=machines&dossier=&etiquette=", 3 << 20}, // un groupe chargé à l'ouverture : 1,9 Mo
	{"/", 6 << 20},           // 4,0 Mo
	{"/correctifs", 8 << 20}, // 5,2 Mo
}

func TestWorkPageBudgets(t *testing.T) {
	if testing.Short() {
		t.Skip("budgets : parc de 600 cibles, ignoré avec -short")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "work.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := storetest.Seed(ctx, st, storetest.Work, 1); err != nil {
		t.Fatal(err)
	}
	st.EnableReadCache(defaultCacheTTL, 4)
	if err := st.Warm(ctx); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "budget")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	get := func(path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, path, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s : %d", path, rec.Code)
		}
		return rec.Body.Len()
	}
	for _, p := range workBudgets {
		sep := "?"
		if strings.Contains(p.path, "?") {
			sep = "&"
		}
		get(p.path + sep + "_=0")
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		size := get(fmt.Sprintf("%s%s_=1", p.path, sep))
		runtime.ReadMemStats(&m1)
		got := m1.TotalAlloc - m0.TotalAlloc
		t.Logf("%-48s %5.1f Mo alloués (budget %d Mo), page de %d Ko", p.path, float64(got)/(1<<20), p.budget>>20, size>>10)
		if got > p.budget {
			t.Errorf("%s : %.1f Mo alloués pour un rendu, budget %d Mo", p.path, float64(got)/(1<<20), p.budget>>20)
		}
	}
}
