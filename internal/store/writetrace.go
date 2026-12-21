package store

import (
	"cmp"
	"context"
	"database/sql"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// Relevé des écritures.
//
// Deux processus partagent la base et SQLite n'a qu'un écrivain à la fois : une transaction
// d'écriture longue bloque l'autre processus (le dashboard ne démarrait plus pendant un tour
// du collecteur). WriteTrace note la durée et l'origine de chaque transaction d'écriture
// (Store.tx) et de chaque écriture directe (Store.exec), pour trouver les plus longues. Éteint
// (cas normal), il ne coûte qu'un chargement atomique par écriture.

// WriteSpan est une écriture relevée : sa fonction d'origine et le temps pendant lequel elle
// a tenu le verrou d'écriture (de BEGIN IMMEDIATE au COMMIT).
type WriteSpan struct {
	Origin string
	Took   time.Duration
}

// WriteTrace accumule les écritures d'un ou plusieurs Store.
type WriteTrace struct {
	mu    sync.Mutex
	spans []WriteSpan
}

func (t *WriteTrace) add(origin string, took time.Duration) {
	t.mu.Lock()
	t.spans = append(t.spans, WriteSpan{origin, took})
	t.mu.Unlock()
}

// Spans renvoie les écritures relevées, la plus longue d'abord.
func (t *WriteTrace) Spans() []WriteSpan {
	t.mu.Lock()
	out := slices.Clone(t.spans)
	t.mu.Unlock()
	slices.SortStableFunc(out, func(a, b WriteSpan) int { return cmp.Compare(b.Took, a.Took) })
	return out
}

// Reset oublie les écritures relevées.
func (t *WriteTrace) Reset() {
	t.mu.Lock()
	t.spans = nil
	t.mu.Unlock()
}

// WriteTotal regroupe les écritures d'une même origine.
type WriteTotal struct {
	Origin string
	Count  int
	Total  time.Duration
	Max    time.Duration
}

// Totals regroupe les écritures par origine, la plus coûteuse en tout d'abord.
func (t *WriteTrace) Totals() []WriteTotal {
	by := map[string]*WriteTotal{}
	for _, s := range t.Spans() {
		w := by[s.Origin]
		if w == nil {
			w = &WriteTotal{Origin: s.Origin}
			by[s.Origin] = w
		}
		w.Count++
		w.Total += s.Took
		w.Max = max(w.Max, s.Took)
	}
	out := make([]WriteTotal, 0, len(by))
	for _, w := range by {
		out = append(out, *w)
	}
	slices.SortFunc(out, func(a, b WriteTotal) int { return cmp.Compare(b.Total, a.Total) })
	return out
}

// TraceWrites relève les écritures de ce Store dans t (nil : arrête le relevé).
func (s *Store) TraceWrites(t *WriteTrace) { s.trace.Store(t) }

// traced note une écriture commencée à start, si le relevé est actif.
func traced(t *WriteTrace, start time.Time) {
	t.add(writeOrigin(), time.Since(start))
}

// writeOrigin : la première fonction appelante hors de ce fichier et des aides d'écriture.
func writeOrigin() string {
	pc := make([]uintptr, 8)
	n := runtime.Callers(3, pc)
	frames := runtime.CallersFrames(pc[:n])
	for {
		f, more := frames.Next()
		name := f.Function
		if i := strings.LastIndex(name, "/"); i >= 0 {
			name = name[i+1:]
		}
		switch {
		case strings.HasSuffix(name, ".(*Store).tx"), strings.HasSuffix(name, ".(*Store).exec"),
			strings.HasSuffix(name, ".traced"), strings.Contains(name, ".(*Store).tx."),
			strings.HasSuffix(name, ".(*Store).batched"), strings.Contains(name, ".(*Store).batched."):
		default:
			return name
		}
		if !more {
			return name
		}
	}
}

// exec est une écriture directe, hors transaction, relevée comme les autres (attente du
// verrou comprise) et relancée si le verrou n'a pas pu être pris.
func (s *Store) exec(ctx context.Context, q string, args ...any) (res sql.Result, err error) {
	if err := s.pace.wait(ctx); err != nil {
		return nil, err
	}
	defer s.pace.done()
	if t := s.trace.Load(); t != nil {
		defer traced(t, time.Now())
	}
	err = s.retryBusy(ctx, func() (err error) {
		res, err = s.db.ExecContext(ctx, q, args...)
		return err
	})
	return res, err
}
