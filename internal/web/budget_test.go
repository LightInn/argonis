package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Budgets de performance des pages, sur le jeu « Realistic » (75 000 constats) : octets
// alloués pour rendre une page dont l'instantané est en cache (première visite d'une adresse).
// Avant optimisation → référence en commentaire ; la marge est d'environ 50 %, car une page
// change plus souvent qu'un calcul. Une page qui copie les constats au lieu de les lire sur
// place (FindingRefs) dépasse d'un ordre de grandeur. Voir aussi internal/store/budget_test.go
// et tools/perf.
var pageBudgets = []struct {
	path   string
	budget uint64
}{
	{"/", 6 << 20},                            // 72 → 2,9 Mo
	{"/projets", 6 << 20},                     // 2,6 Mo
	{"/correctifs", 3 << 20},                  // 70 gestes, dont 62 urgents : 1,6 Mo
	{"/failles", 8 << 20},                     // 107 → 3,9 Mo ; lignes regroupées sur toute la liste : 4,1 Mo
	{"/findings?q=libdeb", 5 << 20},           // 2,2 Mo ; lignes regroupées : 3,5 Mo
	{"/targets/principal%2Fctr-006", 5 << 20}, // 2,1 Mo
	{"/vulns/CVE-2019-00001", 2 << 20},        // 0,9 Mo
}

func TestPageBudgets(t *testing.T) {
	if testing.Short() {
		t.Skip("budgets : jeu de 75 000 constats, ignoré avec -short")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "budget.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := storetest.Seed(ctx, st, storetest.Realistic, 1); err != nil {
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
	// Comme TestWorkPageBudgets : sans GC et sur un seul P, la mesure reprend le compresseur
	// gzip laissé au pool par le rendu de chauffe au lieu d'en compter un neuf (0,8 Mo).
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	get := func(path string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, path, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s : %d", path, rec.Code)
		}
	}
	for _, p := range pageBudgets {
		sep := "?"
		if strings.Contains(p.path, "?") {
			sep = "&"
		}
		get(p.path + sep + "_=0") // gabarits et caches de la page remplis
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		get(fmt.Sprintf("%s%s_=1", p.path, sep)) // adresse neuve : rendu complet
		runtime.ReadMemStats(&m1)
		got := m1.TotalAlloc - m0.TotalAlloc
		t.Logf("%-30s %5.1f Mo alloués (budget %d Mo)", p.path, float64(got)/(1<<20), p.budget>>20)
		if got > p.budget {
			t.Errorf("%s : %.1f Mo alloués pour un rendu, budget %d Mo", p.path, float64(got)/(1<<20), p.budget>>20)
		}
	}
}
