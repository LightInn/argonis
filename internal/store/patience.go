package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Commandes lancées à la main : attendre la base sans se taire.
//
// Le collecteur et le dashboard attendent le verrou d'écriture longtemps et sans rien dire
// (busy_timeout d'une minute, puis quelques essais) : mieux vaut attendre qu'écrire en moins.
// Une commande (argonis token, node revoke, passkey add…) restait ainsi plusieurs minutes
// muette pendant une longue écriture du collecteur (sa mise à niveau de la base après une
// mise à jour, par exemple). Ouverte avec une Patience, elle dit ce qu'elle attend dès la
// première seconde d'attente, réessaie, et renonce au bout de Max avec ErrBusy.

// Patience : comment une commande attend le verrou que l'autre processus tient.
type Patience struct {
	Max     time.Duration // attente au plus, pour l'ouverture puis pour chaque écriture
	Waiting func()        // appelée une fois, à la première attente : dire ce qu'on attend
}

// ErrBusy : la base est restée occupée au-delà de Patience.Max.
var ErrBusy = errors.New("la base est restée occupée par le collecteur (mise à niveau ou longue écriture en cours) ; réessayez dans quelques minutes, `argonis status` dit ce qu'il fait")

// patientBusyMS : ce que SQLite attend seul avant de rendre la main à patience.retry, qui dit
// alors ce qu'elle attend. Court : la commande parle avant que l'utilisateur ne s'inquiète.
const patientBusyMS = 1000

// patientPause : entre deux essais, en plus de l'attente de SQLite.
const patientPause = 250 * time.Millisecond

// patience est l'état d'une Patience dans un Store : la phrase n'est dite qu'une fois.
type patience struct {
	Patience

	once sync.Once
}

// retry exécute f, et la relance tant que le verrou est pris, Max au plus. f ne doit rien
// avoir écrit quand elle échoue (même règle que retryBusy).
func (p *patience) retry(ctx context.Context, f func() error) error {
	start := time.Now()
	err := f()
	for isBusy(err) {
		if time.Since(start) >= p.Max {
			return fmt.Errorf("%w (attente de %s)", ErrBusy, p.Max.Round(time.Second))
		}
		if p.Waiting != nil {
			p.once.Do(p.Waiting)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(patientPause):
		}
		err = f()
	}
	return err
}

// OpenPatient ouvre la base pour une commande lancée à la main : comme Open, mais si l'autre
// processus tient le verrou, elle le dit (p.Waiting) et réessaie, p.Max au plus, à
// l'ouverture (mise à niveau du schéma) comme à chaque écriture.
func OpenPatient(ctx context.Context, path string, p Patience) (*Store, error) {
	return open(ctx, path, &patience{Patience: p})
}
