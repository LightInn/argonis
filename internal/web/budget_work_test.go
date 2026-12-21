package web

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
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
	{"/", 6 << 20}, // 3,0 Mo et 98 Ko (le détail des gestes vient à leur dépliage)
	// À faire à cent gestes (99 ici) : 7,8 Mo et 672 Ko avec le détail de chaque geste rendu
	// d'avance → 2,8 Mo et 69 Ko → 2,1 Mo et 29 Ko, la traîne de « Ensuite » repliée par genre.
	{"/correctifs", 5 << 20},
	{"geste", 1 << 20},                  // le détail d'un geste, chargé à son dépliage (premier geste de À faire) : 0,4 Mo
	{"genre", 3 << 20},                  // un pli par genre, chargé à son dépliage (le premier) : 1,7 Mo
	{"/correctifs?kind=image", 3 << 20}, // un genre entier, sans pli (57 gestes) : 2,0 Mo et 48 Ko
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
	// Le rendu de chauffe laisse un compresseur gzip dans le pool de renderCached ; la mesure
	// doit le reprendre, sinon elle compte un compresseur neuf (0,8 Mo) quelle que soit la page.
	// Un GC entre les deux vide le pool, et un autre P que celui de la chauffe ne voit pas son
	// emplacement privé : selon le tas et l'ordonnancement, 2 passages sur 9 du paquet entier
	// dépassaient. Sans GC et sur un seul P, chaque mesure ne compte que le rendu.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	get := func(path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, path, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s : %d", path, rec.Code)
		}
		return rec.Body.Len()
	}
	for _, p := range workBudgets {
		if re := map[string]*regexp.Regexp{"geste": lazyGeste, "genre": lazyKind}[p.path]; re != nil {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/correctifs", http.NoBody))
			m := re.FindStringSubmatch(rec.Body.String())
			if m == nil {
				t.Fatalf("À faire : aucun %s chargé au dépliage", p.path)
			}
			p.path = html.UnescapeString(m[1])
		}
		sep := "?"
		if strings.Contains(p.path, "?") {
			sep = "&"
		}
		get(p.path + sep + "_=0")
		// TotalAlloc compte tout le processus : une goroutine laissée par un test précédent
		// peut allouer pendant la mesure. Le moins cher de trois rendus est celui de la page.
		var got uint64
		var size int
		for i := 1; i <= 3; i++ {
			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			size = get(fmt.Sprintf("%s%s_=%d", p.path, sep, i))
			runtime.ReadMemStats(&m1)
			if a := m1.TotalAlloc - m0.TotalAlloc; i == 1 || a < got {
				got = a
			}
		}
		t.Logf("%-48s %5.2f Mo alloués (budget %d Mo), page de %d Ko", p.path, float64(got)/(1<<20), p.budget>>20, size>>10)
		if got > p.budget {
			t.Errorf("%s : %.1f Mo alloués pour un rendu, budget %d Mo", p.path, float64(got)/(1<<20), p.budget>>20)
		}
	}
}
