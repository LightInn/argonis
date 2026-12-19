package web

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// benchStore ouvre une base au parc réaliste. ARGONIS_BENCH_DB garde la base entre
// deux lancements (sa création prend du temps) ; sinon elle est créée dans un dossier temporaire.
func benchStore(b *testing.B) *store.Store {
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

var benchPages = []string{"/", "/projets", "/failles", "/failles?relevance=all", "/findings?q=libdeb", "/targets/principal%2Fctr-006", "/vulns/CVE-2019-00001", "/parametres"}

// BenchmarkPages mesure chaque page telle que le dashboard la sert (cache compris).
func BenchmarkPages(b *testing.B) {
	st := benchStore(b)
	st.EnableReadCache(defaultCacheTTL, 4)
	srv, err := New(st, "", "bench")
	if err != nil {
		b.Fatal(err)
	}
	h := srv.Handler()
	for _, p := range benchPages {
		b.Run(p, func(b *testing.B) {
			for b.Loop() {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequestWithContext(b.Context(), http.MethodGet, p, http.NoBody))
				if rec.Code != 200 {
					b.Fatalf("%s : %d %s", p, rec.Code, rec.Body.String())
				}
				_, _ = io.Copy(io.Discard, rec.Body)
			}
		})
	}
}

// BenchmarkPagesRender force le rendu à chaque fois (adresse unique : le cache des
// pages rendues ne sert pas) : c'est le coût d'une première visite.
func BenchmarkPagesRender(b *testing.B) {
	st := benchStore(b)
	st.EnableReadCache(defaultCacheTTL, 4)
	srv, err := New(st, "", "bench")
	if err != nil {
		b.Fatal(err)
	}
	h := srv.Handler()
	for _, p := range benchPages {
		b.Run(p, func(b *testing.B) {
			sep := "?"
			if strings.Contains(p, "?") {
				sep = "&"
			}
			i := 0
			for b.Loop() {
				i++
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequestWithContext(b.Context(), http.MethodGet, fmt.Sprintf("%s%s_=%d", p, sep, i), http.NoBody))
				if rec.Code != 200 {
					b.Fatalf("%s : %d", p, rec.Code)
				}
			}
		})
	}
}

// BenchmarkPagesAfterWrite mesure une page juste après une écriture du collecteur
// (cas réel : la base change à chaque analyse, et à chaque envoi d'un secondaire).
func BenchmarkPagesAfterWrite(b *testing.B) {
	st := benchStore(b)
	st.EnableReadCache(defaultCacheTTL, 4)
	srv, err := New(st, "", "bench")
	if err != nil {
		b.Fatal(err)
	}
	h := srv.Handler()
	ctx := context.Background()
	for _, p := range []string{"/", "/failles"} {
		b.Run(p, func(b *testing.B) {
			for b.Loop() {
				b.StopTimer()
				if err := st.SaveEPSS(ctx, []string{"CVE-2018-00000"}, nil); err != nil {
					b.Fatal(err)
				}
				st.InvalidateReadCache()
				b.StartTimer()
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, p, http.NoBody))
				if rec.Code != 200 {
					b.Fatalf("%s : %d", p, rec.Code)
				}
			}
		})
	}
}

// defaultCacheTTL reprend la durée de cache du dashboard (cmd/argonis).
const defaultCacheTTL = 10e9
