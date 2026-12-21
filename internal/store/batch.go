package store

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"modernc.org/sqlite"
)

// Écritures longues : par lots, en laissant passer l'autre processus.
//
// SQLite n'a qu'un écrivain. Celui qui attend le verrou ne le guette pas en continu : il
// dort entre deux essais, jusqu'à 100 ms (busy_timeout). Des milliers de transactions
// courtes enchaînées sans pause l'affament autant qu'une seule longue (le dashboard a attendu
// plusieurs secondes pendant un rapprochement). Deux règles :
//
//   - batched découpe une grosse écriture en transactions de batchHold au plus ;
//   - pacer : quand ce processus a tenu le verrou batchHold d'affilée (des transactions
//     enchaînées sans pause), la suivante attend yieldGap, assez pour que l'autre processus,
//     à son prochain essai, trouve le verrou libre.

var (
	batchHold = 150 * time.Millisecond // verrou tenu d'affilée avant de laisser la place
	yieldGap  = 110 * time.Millisecond // pause : un peu plus que l'attente maximale de SQLite entre deux essais
)

// pacer mesure les rafales d'écritures d'un processus.
type pacer struct {
	mu         sync.Mutex
	burstStart time.Time // début de la rafale en cours
	lastEnd    time.Time // fin de la dernière écriture
}

// wait précède une écriture : après une rafale de batchHold, elle laisse yieldGap à l'autre processus.
func (p *pacer) wait(ctx context.Context) error {
	p.mu.Lock()
	now := time.Now()
	var pause time.Duration
	switch {
	case now.Sub(p.lastEnd) >= yieldGap: // le verrou a été libre assez longtemps : nouvelle rafale
		p.burstStart = now
	case p.lastEnd.Sub(p.burstStart) >= batchHold:
		pause = yieldGap - now.Sub(p.lastEnd)
		p.burstStart = now.Add(pause)
	}
	p.mu.Unlock()
	if pause <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(pause):
		return nil
	}
}

// done suit une écriture.
func (p *pacer) done() {
	p.mu.Lock()
	p.lastEnd = time.Now()
	p.mu.Unlock()
}

// batched écrit n éléments par lots : write(tx, i) écrit l'élément i. Chaque lot est une
// transaction : une écriture interrompue garde les lots déjà validés, write doit donc laisser
// la base cohérente élément par élément.
func (s *Store) batched(ctx context.Context, n int, write func(tx *sql.Tx, i int) error) error {
	for i := 0; i < n; {
		next := i
		err := s.tx(ctx, func(tx *sql.Tx) error {
			start := time.Now()
			for next = i; next < n && (next == i || time.Since(start) < batchHold); next++ {
				if err := write(tx, next); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		i = next
	}
	return nil
}

// busyRetries : nouvelles tentatives quand le verrou n'a pas pu être pris dans le délai
// d'attente (busy_timeout). Rien n'a été écrit dans ce cas : réessayer est sans risque.
const busyRetries = 3

// isBusy dit si l'erreur vient d'un verrou que SQLite n'a pas pu prendre (SQLITE_BUSY,
// SQLITE_LOCKED).
func isBusy(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code() & 0xff {
	case 5, 6: // SQLITE_BUSY, SQLITE_LOCKED
		return true
	}
	return false
}

// retryBusy du Store : en silence (retryBusy), ou en disant ce qu'il attend (OpenPatient).
func (s *Store) retryBusy(ctx context.Context, f func() error) error {
	if s.wait != nil {
		return s.wait.retry(ctx, f)
	}
	return retryBusy(ctx, f)
}

// retryBusy exécute f, et la relance si le verrou n'a pas pu être pris. f ne doit rien avoir
// écrit quand elle échoue (une transaction annulée, une requête refusée d'entrée).
func retryBusy(ctx context.Context, f func() error) error {
	err := f()
	for try := 1; try <= busyRetries && isBusy(err) && ctx.Err() == nil; try++ {
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(try) * 200 * time.Millisecond):
		}
		err = f()
	}
	return err
}
